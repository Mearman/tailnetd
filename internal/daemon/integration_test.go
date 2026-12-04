package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/Mearman/tailnetd/internal/dns"
	"github.com/Mearman/tailnetd/internal/fakeip"
	"github.com/Mearman/tailnetd/internal/router"
	"github.com/Mearman/tailnetd/internal/tun"
)

func TestMultiTailnetIntegrationCollidingIPsAndLANOverlap(t *testing.T) {
	pool, err := fakeip.NewPool(netip.MustParsePrefix("198.18.0.0/15"), filepath.Join(t.TempDir(), "fakeip.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := router.New([]string{"alpha", "beta"})
	r.Update(router.Snapshot{
		Name:           "alpha",
		BackendState:   "Running",
		MagicDNSSuffix: "alpha-one.ts.net",
		Peers: []router.Peer{
			{HostName: "web", DNSName: "web.alpha-one.ts.net.", IPv4: netip.MustParseAddr("100.64.0.10"), Online: true},
		},
		Subnets: []netip.Prefix{
			netip.MustParsePrefix("192.168.50.0/24"), // Overlaps simulated local LAN below.
			netip.MustParsePrefix("10.20.0.0/16"),
		},
	})
	r.Update(router.Snapshot{
		Name:           "beta",
		BackendState:   "Running",
		MagicDNSSuffix: "beta-two.ts.net",
		Peers: []router.Peer{
			{HostName: "web", DNSName: "web.beta-two.ts.net.", IPv4: netip.MustParseAddr("100.64.0.10"), Online: true},
		},
		Subnets: []netip.Prefix{
			netip.MustParsePrefix("10.32.0.0/16"),
		},
	})

	lans := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	desiredSubs := r.DesiredSubnets(pool.Prefix(), lans)
	if len(desiredSubs) != 2 {
		t.Fatalf("DesiredSubnets = %v, want 10.20.0.0/16 and 10.32.0.0/16 (skipping LAN)", desiredSubs)
	}

	dial := func(_ context.Context, tailnet, network, address string) (net.Conn, error) {
		if network == "tcp" && address == "100.64.0.10:80" {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = io.WriteString(c2, "from-"+tailnet)
			}()
			return c1, nil
		}
		return nil, errors.New("unexpected dial")
	}

	dnsSrv := dns.NewServer("127.0.0.1:0", r, pool, func(string) (dns.QueryClient, bool) { return nil, false })
	if err := dnsSrv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dnsSrv.Shutdown(context.Background()) }()

	eng, err := tun.NewEngine(1500, pool, r, dial, nil, func() []netip.Prefix { return lans }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	clientEP := channel.New(256, 1500, "")
	clientStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer func() {
		clientEP.Close()
		clientStack.Close()
	}()
	if err := clientStack.CreateNIC(1, clientEP); err != nil {
		t.Fatal(err)
	}
	if err := clientStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(pool.Gateway().As4()), PrefixLen: 15},
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	clientStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			pb := clientEP.ReadContext(ctx)
			if pb == nil {
				return
			}
			v := pb.ToView()
			raw := make([]byte, len(v.AsSlice()))
			copy(raw, v.AsSlice())
			v.Release()
			pb.DecRef()
			eng.InjectInbound(raw)
		}
	}()
	go func() {
		for {
			raw, ok := eng.ReadOutbound(ctx)
			if !ok {
				return
			}
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
			clientEP.InjectInbound(header.IPv4ProtocolNumber, pb)
			pb.DecRef()
		}
	}()

	dnsClient := &mdns.Client{Timeout: 2 * time.Second}
	resolve := func(fqdn string) netip.Addr {
		m := new(mdns.Msg)
		m.SetQuestion(mdns.Fqdn(fqdn), mdns.TypeA)
		resp, _, err := dnsClient.Exchange(m, dnsSrv.BoundAddr())
		if err != nil {
			t.Fatal(err)
		}
		if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("resolve %s got Rcode=%d len=%d", fqdn, resp.Rcode, len(resp.Answer))
		}
		ip, _ := netip.AddrFromSlice(resp.Answer[0].(*mdns.A).A.To4())
		return ip
	}

	alphaFake := resolve("web.alpha-one.ts.net")
	betaFake := resolve("web.beta-two.ts.net")
	if alphaFake == betaFake {
		t.Fatalf("alpha and beta colliding hosts shared FakeIP %s", alphaFake)
	}

	fetchBanner := func(ip netip.Addr) string {
		c, err := gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4(ip.As4()),
			Port: 80,
		}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		b, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	if got := fetchBanner(alphaFake); got != "from-alpha" {
		t.Fatalf("alphaFake returned %q, want from-alpha", got)
	}
	if got := fetchBanner(betaFake); got != "from-beta" {
		t.Fatalf("betaFake returned %q, want from-beta", got)
	}
}

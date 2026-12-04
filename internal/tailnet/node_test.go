package tailnet

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/Mearman/tailnetd/internal/config"
)

func TestSnapshotFromStatus(t *testing.T) {
	sub := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("10.32.0.0/20")})
	pk := key.NewNode().Public()
	st := &ipnstate.Status{
		BackendState: "Running",
		CurrentTailnet: &ipnstate.TailnetStatus{
			MagicDNSSuffix: "work.ts.net",
		},
		Self: &ipnstate.PeerStatus{
			HostName:     "air",
			DNSName:      "air.work.ts.net.",
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")},
			Online:       true,
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pk: {
				HostName:      "router",
				DNSName:       "router.work.ts.net.",
				TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.3")},
				Online:        true,
				PrimaryRoutes: &sub,
			},
		},
	}
	dnsCfg := &tailcfg.DNSConfig{
		Routes: map[string][]*dnstype.Resolver{
			"corp.example": {{Addr: "10.32.0.2"}},
		},
		Domains: []string{"work.ts.net"},
	}

	snap := snapshotFromStatus("work", st, dnsCfg, "")
	if snap.MagicDNSSuffix != "work.ts.net" {
		t.Fatalf("MagicDNSSuffix = %q", snap.MagicDNSSuffix)
	}
	if snap.Self == nil || snap.Self.HostName != "air" {
		t.Fatalf("Self = %+v", snap.Self)
	}
	if len(snap.Peers) != 1 || snap.Peers[0].IPv4 != netip.MustParseAddr("100.64.0.3") {
		t.Fatalf("Peers = %+v", snap.Peers)
	}
	if len(snap.Subnets) != 1 || snap.Subnets[0] != netip.MustParsePrefix("10.32.0.0/20") {
		t.Fatalf("Subnets = %v", snap.Subnets)
	}
	if len(snap.SplitDNSDomains) != 1 || snap.SplitDNSDomains[0] != "corp.example" {
		t.Fatalf("SplitDNSDomains = %v", snap.SplitDNSDomains)
	}
}

func TestHandleInboundTCPRespectsShieldsUpAndLANTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "pong")
	}()

	addrPort := netip.MustParseAddrPort(ln.Addr().String())
	n := &Node{
		name: "personal",
		cfg: config.TailnetConfig{
			Name:      "personal",
			ShieldsUp: false,
		},
		inboundTarget: func() (netip.Addr, bool) {
			return netip.MustParseAddr("192.0.2.10"), true
		},
	}
	// Swap helper only to point at test listener via explicit override? Config rejects 127.0.0.1,
	// so verify splice directly and check ShieldsUp/missing-target rejection on handleInboundTCP.
	if h, intercept := n.handleInboundTCP(netip.MustParseAddrPort("100.64.0.5:1234"), addrPort); !intercept || h == nil {
		t.Fatalf("expected handler when shields_up=false and LAN target present")
	}

	n.cfg.ShieldsUp = true
	if h, intercept := n.handleInboundTCP(netip.MustParseAddrPort("100.64.0.5:1234"), addrPort); !intercept || h != nil {
		t.Fatalf("expected nil handler rejection when shields_up=true, got (%v, %v)", h != nil, intercept)
	}

	// Verify splice forwards data bidirectionally.
	c1, c2 := net.Pipe()
	backendConn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer c2.Close()
		defer backendConn.Close()
		splice(c2, backendConn)
	}()
	buf := make([]byte, 4)
	_, err = io.ReadFull(c1, buf)
	_ = c1.Close()
	if err != nil || string(buf) != "pong" {
		t.Fatalf("splice got (%q, %v), want (pong, nil)", string(buf), err)
	}
}

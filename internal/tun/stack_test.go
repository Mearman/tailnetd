package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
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
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/Mearman/tailnetd/internal/fakeip"
	"github.com/Mearman/tailnetd/internal/router"
)

func TestEngineTCPUDPICMPAndRejectUnknown(t *testing.T) {
	pool, err := fakeip.NewPool(netip.MustParsePrefix("198.18.0.0/15"), "")
	if err != nil {
		t.Fatal(err)
	}
	r := router.New([]string{"work"})
	r.Update(router.Snapshot{
		Name:         "work",
		BackendState: "Running",
		Subnets:      []netip.Prefix{netip.MustParsePrefix("10.32.0.0/16")},
	})

	fakeHost, err := pool.Assign(fakeip.Target{
		Tailnet: "work",
		Host:    "db.work.ts.net",
		RealIP:  netip.MustParseAddr("100.64.0.10"),
	})
	if err != nil {
		t.Fatal(err)
	}

	dial := func(_ context.Context, tailnet, network, address string) (net.Conn, error) {
		if tailnet != "work" {
			return nil, errors.New("wrong tailnet")
		}
		if address == "100.64.0.10:8080" && network == "tcp" {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				buf := make([]byte, 16)
				n, _ := c2.Read(buf)
				_, _ = c2.Write(append([]byte("echo:"), buf[:n]...))
			}()
			return c1, nil
		}
		if address == "10.32.1.2:5353" && network == "udp" {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				buf := make([]byte, 32)
				n, _ := c2.Read(buf)
				_, _ = c2.Write(append([]byte("udp:"), buf[:n]...))
			}()
			return c1, nil
		}
		return nil, errors.New("unexpected destination: " + network + " " + address)
	}

	ping := func(_ context.Context, tailnet string, dst netip.Addr) (time.Duration, error) {
		if tailnet == "work" && dst == netip.MustParseAddr("100.64.0.10") {
			return 12 * time.Millisecond, nil
		}
		return 0, errors.New("unreachable")
	}

	eng, err := NewEngine(1500, pool, r, dial, ping, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	eng.SetDNSHandler(func(_ context.Context, req *mdns.Msg) *mdns.Msg {
		resp := new(mdns.Msg)
		resp.SetReply(req)
		if len(req.Question) > 0 && req.Question[0].Name == "db.work.ts.net." {
			resp.Answer = []mdns.RR{
				&mdns.A{
					Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
					A:   fakeHost.AsSlice(),
				},
			}
		}
		return resp
	})

	// Create a client gVisor stack simulating the host kernel sending packets over utun.
	clientEP := channel.New(256, 1500, "")
	clientStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer func() {
		clientEP.Close()
		clientStack.Close()
	}()
	if err := clientStack.CreateNIC(1, clientEP); err != nil {
		t.Fatal(err)
	}
	clientAddr := tcpip.AddrFrom4(pool.Gateway().As4())
	if err := clientStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: clientAddr, PrefixLen: 15},
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	clientStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Bridge clientEP <-> eng.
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
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			clientEP.InjectInbound(header.IPv4ProtocolNumber, pb)
			pb.DecRef()
		}
	}()

	// 1. Test TCP over FakeIP.
	tcpConn, err := gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeHost.As4()),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("TCP dial via FakeIP failed: %v", err)
	}
	if _, err := io.WriteString(tcpConn, "hi"); err != nil {
		t.Fatal(err)
	}
	_ = tcpConn.CloseWrite()
	got, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil || string(got) != "echo:hi" {
		t.Fatalf("TCP reply = (%q, %v), want (echo:hi, nil)", string(got), err)
	}

	// 2. Test unknown FakeIP gets RST immediately (never dials direct).
	unmapped := tcpip.AddrFrom4([4]byte{198, 19, 250, 250})
	if badConn, err := gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: unmapped,
		Port: 8080,
	}, ipv4.ProtocolNumber); err == nil {
		_ = badConn.Close()
		t.Fatalf("expected connection refused for unmapped FakeIP")
	}

	// 3. Test UDP over advertised subnet.
	udpConn, err := gonet.DialUDP(clientStack, &tcpip.FullAddress{NIC: 1, Addr: clientAddr}, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{10, 32, 1, 2}),
		Port: 5353,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("UDP dial via subnet failed: %v", err)
	}
	if _, err := io.WriteString(udpConn, "pkt"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := udpConn.Read(buf)
	_ = udpConn.Close()
	if err != nil || string(buf[:n]) != "udp:pkt" {
		t.Fatalf("UDP reply = (%q, %v), want (udp:pkt, nil)", string(buf[:n]), err)
	}

	// 4. Test UDP and TCP DNS queries to pool.Peer():53 inside the gVisor stack.
	dnsPeer := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(pool.Peer().As4()), Port: 53}
	dnsReq := new(mdns.Msg)
	dnsReq.SetQuestion("db.work.ts.net.", mdns.TypeA)
	packedReq, err := dnsReq.Pack()
	if err != nil {
		t.Fatal(err)
	}

	dnsUDP, err := gonet.DialUDP(clientStack, &tcpip.FullAddress{NIC: 1, Addr: clientAddr}, &dnsPeer, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("UDP DNS dial failed: %v", err)
	}
	if _, err := dnsUDP.Write(packedReq); err != nil {
		t.Fatal(err)
	}
	dnsBuf := make([]byte, 512)
	_ = dnsUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	dn, err := dnsUDP.Read(dnsBuf)
	_ = dnsUDP.Close()
	if err != nil {
		t.Fatalf("UDP DNS read failed: %v", err)
	}
	var udpReply mdns.Msg
	if err := udpReply.Unpack(dnsBuf[:dn]); err != nil || len(udpReply.Answer) != 1 {
		t.Fatalf("UDP DNS unpack = (%v, answers=%d)", err, len(udpReply.Answer))
	}
	if gotIP := udpReply.Answer[0].(*mdns.A).A.String(); gotIP != fakeHost.String() {
		t.Fatalf("UDP DNS answer = %s, want %s", gotIP, fakeHost)
	}

	dnsTCP, err := gonet.DialContextTCP(ctx, clientStack, dnsPeer, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("TCP DNS dial failed: %v", err)
	}
	frame := make([]byte, 2+len(packedReq))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(packedReq)))
	copy(frame[2:], packedReq)
	if _, err := dnsTCP.Write(frame); err != nil {
		t.Fatal(err)
	}
	var lenHdr [2]byte
	if _, err := io.ReadFull(dnsTCP, lenHdr[:]); err != nil {
		t.Fatal(err)
	}
	tcpBody := make([]byte, binary.BigEndian.Uint16(lenHdr[:]))
	if _, err := io.ReadFull(dnsTCP, tcpBody); err != nil {
		t.Fatal(err)
	}
	_ = dnsTCP.Close()
	var tcpReply mdns.Msg
	if err := tcpReply.Unpack(tcpBody); err != nil || len(tcpReply.Answer) != 1 {
		t.Fatalf("TCP DNS unpack = (%v, answers=%d)", err, len(tcpReply.Answer))
	}
	if gotIP := tcpReply.Answer[0].(*mdns.A).A.String(); gotIP != fakeHost.String() {
		t.Fatalf("TCP DNS answer = %s, want %s", gotIP, fakeHost)
	}

	// 5. Test ICMPv4 Echo Request over FakeIP produces checksummed Echo Reply with matching ID/seq.
	icmpEng, err := NewEngine(1500, pool, r, dial, ping, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer icmpEng.Close()

	req := make([]byte, header.IPv4MinimumSize+8+4)
	copy(req[header.IPv4MinimumSize+8:], []byte("ping"))
	binary.BigEndian.PutUint16(req[header.IPv4MinimumSize+4:], 42)
	binary.BigEndian.PutUint16(req[header.IPv4MinimumSize+6:], 7)
	ic := header.ICMPv4(req[header.IPv4MinimumSize:])
	ic.SetType(header.ICMPv4Echo)
	ic.SetCode(0)
	ic.SetChecksum(header.ICMPv4Checksum(ic, 0))
	ipH := header.IPv4(req)
	ipH.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(req)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     clientAddr,
		DstAddr:     tcpip.AddrFrom4(fakeHost.As4()),
	})
	ipH.SetChecksum(^ipH.CalculateChecksum())
	icmpEng.InjectInbound(req)

	replyCtx, replyCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer replyCancel()
	rep, ok := icmpEng.ReadOutbound(replyCtx)
	if !ok {
		t.Fatalf("expected ICMP Echo Reply")
	}
	repICMP := header.ICMPv4(rep[header.IPv4MinimumSize:])
	if repICMP.Type() != header.ICMPv4EchoReply || repICMP.Ident() != 42 || repICMP.Sequence() != 7 {
		t.Fatalf("unexpected ICMP reply: type=%d id=%d seq=%d", repICMP.Type(), repICMP.Ident(), repICMP.Sequence())
	}
}

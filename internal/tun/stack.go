// Package tun runs the gVisor userspace packet engine and OS tunnel integration.
package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/Mearman/tailnetd/internal/fakeip"
	"github.com/Mearman/tailnetd/internal/router"
)

const (
	nicID          = tcpip.NICID(1)
	maxInFlightTCP = 1024
	udpIdleTimeout = 2 * time.Minute
	dialTimeout    = 15 * time.Second
	pingTimeout    = 5 * time.Second
)

// DialFunc dials an outbound TCP or UDP connection across a named tailnet.
type DialFunc func(ctx context.Context, tailnet, network, address string) (net.Conn, error)

// PingFunc measures ICMP round-trip reachability across a named tailnet.
type PingFunc func(ctx context.Context, tailnet string, dst netip.Addr) (time.Duration, error)

// DNSHandler answers a decoded DNS query inside the tunnel engine.
type DNSHandler func(ctx context.Context, req *mdns.Msg) *mdns.Msg

// Engine bridges raw IP packets with gVisor TCP/UDP forwarders and tailnet dials.
type Engine struct {
	ep          *channel.Endpoint
	stack       *stack.Stack
	pool        *fakeip.Pool
	router      *router.Router
	dial        DialFunc
	ping        PingFunc
	dnsHandler  DNSHandler
	lanPrefixes func() []netip.Prefix
	logf        func(string, ...any)

	icmpReplies chan []byte
	outbound    chan []byte
	pumpCancel  context.CancelFunc
	pumpWG      sync.WaitGroup
	closeOnce   sync.Once
	closedCh    chan struct{}
}

// NewEngine creates an in-process gVisor forwarding engine wired to pool and router.
func NewEngine(mtu uint32, pool *fakeip.Pool, r *router.Router, dial DialFunc, ping PingFunc, lanPrefixes func() []netip.Prefix, logf func(string, ...any)) (*Engine, error) {
	if logf == nil {
		logf = log.Printf
	}
	if lanPrefixes == nil {
		lanPrefixes = func() []netip.Prefix { return nil }
	}
	ep := channel.New(1024, mtu, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	if err := s.CreateNIC(nicID, ep); err != nil {
		ep.Close()
		s.Close()
		return nil, errors.New(err.String())
	}
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		ep.Close()
		s.Close()
		return nil, errors.New(err.String())
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		ep.Close()
		s.Close()
		return nil, errors.New(err.String())
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
	})

	pumpCtx, pumpCancel := context.WithCancel(context.Background())
	eng := &Engine{
		ep:          ep,
		stack:       s,
		pool:        pool,
		router:      r,
		dial:        dial,
		ping:        ping,
		lanPrefixes: lanPrefixes,
		logf:        logf,
		outbound:    make(chan []byte, 512),
		pumpCancel:  pumpCancel,
		closedCh:    make(chan struct{}),
	}

	tcpFwd := tcp.NewForwarder(s, 0, maxInFlightTCP, eng.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, eng.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	eng.pumpWG.Add(1)
	go eng.pumpStackOutbound(pumpCtx)

	return eng, nil
}

// SetDNSHandler installs an in-stack DNS responder on pool.Peer():53.
func (e *Engine) SetDNSHandler(h DNSHandler) {
	e.dnsHandler = h
}

// Close shuts down the gVisor stack and channel endpoint.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		close(e.closedCh)
		e.pumpCancel()
		e.ep.Close()
		e.pumpWG.Wait()
		e.stack.Close()
	})
}

func (e *Engine) pumpStackOutbound(ctx context.Context) {
	defer e.pumpWG.Done()
	for {
		pb := e.ep.ReadContext(ctx)
		if pb == nil {
			return
		}
		v := pb.ToView()
		cp := make([]byte, len(v.AsSlice()))
		copy(cp, v.AsSlice())
		v.Release()
		pb.DecRef()
		select {
		case e.outbound <- cp:
		case <-e.closedCh:
			return
		default:
		}
	}
}

// InjectInbound feeds a raw IP packet received from utun (or a unit test) into the engine.
func (e *Engine) InjectInbound(raw []byte) {
	if len(raw) < header.IPv4MinimumSize || (raw[0]>>4) != header.IPv4Version {
		return
	}
	ipHdr := header.IPv4(raw)
	ihl := int(ipHdr.HeaderLength())
	if ihl < header.IPv4MinimumSize || len(raw) < ihl || int(ipHdr.TotalLength()) > len(raw) {
		return
	}
	pktSlice := raw[:ipHdr.TotalLength()]

	// Handle unfragmented ICMPv4 Echo Requests ourselves so replies occur only on real tailnet RTT.
	if ipHdr.Protocol() == uint8(header.ICMPv4ProtocolNumber) &&
		ipHdr.Flags()&header.IPv4FlagMoreFragments == 0 &&
		ipHdr.FragmentOffset() == 0 &&
		len(pktSlice)-ihl >= header.ICMPv4MinimumSize {
		icmpHdr := header.ICMPv4(pktSlice[ihl:])
		if icmpHdr.Type() == header.ICMPv4Echo && icmpHdr.Code() == 0 {
			cp := make([]byte, len(pktSlice))
			copy(cp, pktSlice)
			go e.handleICMPEcho(cp, ihl)
			return
		}
	}

	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pktSlice),
	})
	e.ep.InjectInbound(header.IPv4ProtocolNumber, pb)
	pb.DecRef()
}

// ReadOutbound blocks for the next outgoing IP packet from either gVisor or ICMP echo replies.
func (e *Engine) ReadOutbound(ctx context.Context) ([]byte, bool) {
	select {
	case pkt := <-e.outbound:
		return pkt, true
	case <-ctx.Done():
		return nil, false
	case <-e.closedCh:
		return nil, false
	}
}

func (e *Engine) resolveDestination(dst netip.Addr) (tailnet string, target netip.Addr, ok bool) {
	if !dst.Is4() {
		return "", netip.Addr{}, false
	}
	if e.pool.Contains(dst) {
		t, found := e.pool.Lookup(dst)
		if !found {
			return "", netip.Addr{}, false
		}
		return t.Tailnet, t.RealIP, true
	}
	tn, found := e.router.RouteForIP(dst, e.lanPrefixes())
	if !found {
		return "", netip.Addr{}, false
	}
	return tn, dst, true
}

func (e *Engine) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		r.Complete(true)
		return
	}
	if dstIP == e.pool.Peer() && id.LocalPort == 53 && e.dnsHandler != nil {
		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		localConn := gonet.NewTCPConn(&wq, ep)
		defer localConn.Close()
		e.serveDNSTCP(localConn)
		return
	}
	tailnet, realIP, ok := e.resolveDestination(dstIP)
	if !ok || e.dial == nil {
		// Never dial direct when a destination is unclaimed or unknown; reset to prevent loops.
		r.Complete(true)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	remoteAddr := netip.AddrPortFrom(realIP, id.LocalPort).String()
	remoteConn, err := e.dial(ctx, tailnet, "tcp", remoteAddr)
	cancel()
	if err != nil {
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		_ = remoteConn.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)

	localConn := gonet.NewTCPConn(&wq, ep)
	defer localConn.Close()
	defer remoteConn.Close()
	spliceConns(localConn, remoteConn)
}

func (e *Engine) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return false
	}
	if dstIP == e.pool.Peer() && id.LocalPort == 53 && e.dnsHandler != nil {
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		localConn := gonet.NewUDPConn(&wq, ep)
		go e.serveDNSUDP(localConn)
		return true
	}
	tailnet, realIP, ok := e.resolveDestination(dstIP)
	if !ok || e.dial == nil {
		return false
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return false
	}
	localConn := gonet.NewUDPConn(&wq, ep)

	go func() {
		defer localConn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		remoteAddr := netip.AddrPortFrom(realIP, id.LocalPort).String()
		remoteConn, dialErr := e.dial(ctx, tailnet, "udp", remoteAddr)
		cancel()
		if dialErr != nil {
			return
		}
		defer remoteConn.Close()
		relayUDP(localConn, remoteConn, udpIdleTimeout)
	}()
	return true
}

func (e *Engine) serveDNSUDP(conn *gonet.UDPConn) {
	defer conn.Close()
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := conn.Read(buf)
		if err != nil || n == 0 {
			return
		}
		var req mdns.Msg
		if err := req.Unpack(buf[:n]); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
		resp := e.dnsHandler(ctx, &req)
		cancel()
		if resp == nil {
			continue
		}
		raw, err := resp.Pack()
		if err != nil {
			continue
		}
		_, _ = conn.Write(raw)
	}
}

func (e *Engine) serveDNSTCP(conn *gonet.TCPConn) {
	var lenBuf [2]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 {
			return
		}
		msgBuf := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, msgBuf); err != nil {
			return
		}
		var req mdns.Msg
		if err := req.Unpack(msgBuf); err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
		resp := e.dnsHandler(ctx, &req)
		cancel()
		if resp == nil {
			return
		}
		raw, err := resp.Pack()
		if err != nil {
			return
		}
		frame := make([]byte, 2+len(raw))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(raw)))
		copy(frame[2:], raw)
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

func (e *Engine) handleICMPEcho(reqPkt []byte, ihl int) {
	if e.ping == nil {
		return
	}
	ipHdr := header.IPv4(reqPkt)
	srcRaw := ipHdr.SourceAddress()
	dstRaw := ipHdr.DestinationAddress()
	srcIP, ok1 := netip.AddrFromSlice(srcRaw.AsSlice())
	dstIP, ok2 := netip.AddrFromSlice(dstRaw.AsSlice())
	if !ok1 || !ok2 {
		return
	}
	tailnet, realIP, ok := e.resolveDestination(dstIP)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
	_, err := e.ping(ctx, tailnet, realIP)
	cancel()
	if err != nil {
		return
	}

	icmpPayload := reqPkt[ihl:]
	reply := make([]byte, header.IPv4MinimumSize+len(icmpPayload))
	copy(reply[header.IPv4MinimumSize:], icmpPayload)

	repIP := header.IPv4(reply)
	repIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(reply)),
		ID:          ipHdr.ID(),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(dstIP.As4()),
		DstAddr:     tcpip.AddrFrom4(srcIP.As4()),
	})
	repIP.SetChecksum(^repIP.CalculateChecksum())

	repICMP := header.ICMPv4(reply[header.IPv4MinimumSize:])
	repICMP.SetType(header.ICMPv4EchoReply)
	repICMP.SetCode(0)
	repICMP.SetChecksum(0)
	repICMP.SetChecksum(header.ICMPv4Checksum(repICMP, 0))

	select {
	case e.outbound <- reply:
	case <-e.closedCh:
	default:
	}
}

func spliceConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}

func relayUDP(localConn, remoteConn net.Conn, idle time.Duration) {
	done := make(chan struct{}, 2)
	copyDgrams := func(dst, src net.Conn) {
		buf := make([]byte, 64*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go copyDgrams(remoteConn, localConn)
	go copyDgrams(localConn, remoteConn)
	<-done
}

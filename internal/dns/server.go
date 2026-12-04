// Package dns serves MagicDNS, short alias, and split-DNS lookups mapped to FakeIPs.
package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/Mearman/tailnetd/internal/fakeip"
	"github.com/Mearman/tailnetd/internal/router"
)

var tailscaleULA = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

// QueryClient resolves split-DNS queries against a connected tailnet.
type QueryClient interface {
	QueryDNS(ctx context.Context, qname, qtype string) ([]byte, error)
}

// Server serves UDP and TCP DNS on the FakeIP gateway address.
type Server struct {
	addr     string
	router   *router.Router
	pool     *fakeip.Pool
	getNode  func(name string) (QueryClient, bool)
	udpSrv   *mdns.Server
	tcpSrv   *mdns.Server
	mu       sync.Mutex
	boundUDP net.Addr
	boundTCP net.Addr
}

// NewServer creates a DNS server bound to listenAddr (for example "198.18.0.1:53").
func NewServer(listenAddr string, r *router.Router, pool *fakeip.Pool, getNode func(string) (QueryClient, bool)) *Server {
	return &Server{
		addr:    listenAddr,
		router:  r,
		pool:    pool,
		getNode: getNode,
	}
}

// Start binds UDP and TCP DNS listeners and serves until Shutdown is called.
func (s *Server) Start() error {
	pc, err := net.ListenPacket("udp4", s.addr)
	if err != nil {
		return fmt.Errorf("listen udp4 %s: %w", s.addr, err)
	}
	tcpAddr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp4", tcpAddr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("listen tcp4 %s: %w", tcpAddr, err)
	}

	s.mu.Lock()
	s.boundUDP = pc.LocalAddr()
	s.boundTCP = ln.Addr()
	mux := mdns.HandlerFunc(s.serveDNS)
	s.udpSrv = &mdns.Server{PacketConn: pc, Handler: mux}
	s.tcpSrv = &mdns.Server{Listener: ln, Handler: mux}
	s.mu.Unlock()

	errCh := make(chan error, 2)
	go func() {
		if err := s.udpSrv.ActivateAndServe(); err != nil {
			errCh <- err
		}
	}()
	go func() {
		if err := s.tcpSrv.ActivateAndServe(); err != nil {
			errCh <- err
		}
	}()

	// Wait briefly to catch immediate listener errors.
	select {
	case err := <-errCh:
		_ = s.Shutdown(context.Background())
		return err
	case <-time.After(50 * time.Millisecond):
		return nil
	}
}

// BoundAddr returns the active UDP listener address, useful when started on port 0 in tests.
func (s *Server) BoundAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.boundUDP == nil {
		return s.addr
	}
	return s.boundUDP.String()
}

// Shutdown stops both UDP and TCP DNS servers gracefully.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	udpSrv := s.udpSrv
	tcpSrv := s.tcpSrv
	s.mu.Unlock()

	var firstErr error
	if udpSrv != nil {
		if err := udpSrv.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if tcpSrv != nil {
		if err := tcpSrv.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// HandleQuery exposes DNS resolution logic directly for unit and integration tests.
func (s *Server) HandleQuery(ctx context.Context, req *mdns.Msg) *mdns.Msg {
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true

	if len(req.Question) == 0 {
		resp.Rcode = mdns.RcodeFormatError
		return resp
	}

	q := req.Question[0]
	res := s.router.Resolve(q.Name)

	switch res.Outcome {
	case router.OutcomeTemporaryError:
		resp.Rcode = mdns.RcodeServerFailure
		return resp
	case router.OutcomeNotFound:
		setNXDOMAIN(resp, q.Name)
		return resp
	case router.OutcomeNoData:
		resp.Rcode = mdns.RcodeSuccess
		return resp
	case router.OutcomeFound:
		if q.Qtype == mdns.TypeA || q.Qtype == mdns.TypeANY {
			fakeIP, err := s.pool.Assign(fakeip.Target{
				Tailnet: res.Tailnet,
				Host:    res.CanonicalHost,
				RealIP:  res.RealIP,
			})
			if err != nil {
				resp.Rcode = mdns.RcodeServerFailure
				return resp
			}
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{
					Name:   q.Name,
					Rrtype: mdns.TypeA,
					Class:  mdns.ClassINET,
					Ttl:    30,
				},
				A: fakeIP.AsSlice(),
			})
		}
		// For AAAA or non-A queries on a known IPv4 host, return NODATA (NOERROR + empty answer) so dual-stack clients use the FakeIP A record.
		resp.Rcode = mdns.RcodeSuccess
		return resp
	case router.OutcomeSplitDNS:
		return s.forwardSplitDNS(ctx, req, q, res.Tailnet)
	default:
		setNXDOMAIN(resp, q.Name)
		return resp
	}
}

func (s *Server) serveDNS(w mdns.ResponseWriter, req *mdns.Msg) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp := s.HandleQuery(ctx, req)
	_ = w.WriteMsg(resp)
}

func (s *Server) forwardSplitDNS(ctx context.Context, req *mdns.Msg, q mdns.Question, tailnet string) *mdns.Msg {
	resp := new(mdns.Msg)
	resp.SetReply(req)

	node, ok := s.getNode(tailnet)
	if !ok || node == nil {
		resp.Rcode = mdns.RcodeServerFailure
		return resp
	}
	qtypeStr := mdns.TypeToString[q.Qtype]
	if qtypeStr == "" {
		qtypeStr = "A"
	}
	raw, err := node.QueryDNS(ctx, q.Name, qtypeStr)
	if err != nil {
		resp.Rcode = mdns.RcodeServerFailure
		return resp
	}
	var upstream mdns.Msg
	if err := upstream.Unpack(raw); err != nil {
		resp.Rcode = mdns.RcodeServerFailure
		return resp
	}

	resp.Rcode = upstream.Rcode
	resp.Authoritative = upstream.Authoritative
	resp.RecursionAvailable = true
	resp.Ns = upstream.Ns
	resp.Extra = upstream.Extra

	for _, rr := range upstream.Answer {
		switch v := rr.(type) {
		case *mdns.A:
			addr, ok := netip.AddrFromSlice(v.A.To4())
			if ok && s.router.IsTailnetOwnedIP(tailnet, addr) {
				fakeIP, err := s.pool.Assign(fakeip.Target{
					Tailnet: tailnet,
					Host:    strings.TrimSuffix(strings.ToLower(v.Hdr.Name), "."),
					RealIP:  addr,
				})
				if err == nil {
					cp := *v
					cp.A = fakeIP.AsSlice()
					resp.Answer = append(resp.Answer, &cp)
					continue
				}
			}
			resp.Answer = append(resp.Answer, v)
		case *mdns.AAAA:
			addr, ok := netip.AddrFromSlice(v.AAAA.To16())
			// Omit tailnet ULA IPv6 records because our FakeIP TUN routes IPv4 FakeIPs and leaves native IPv6 free for Tailscale.app.
			if ok && tailscaleULA.Contains(addr) {
				continue
			}
			resp.Answer = append(resp.Answer, v)
		default:
			resp.Answer = append(resp.Answer, rr)
		}
	}
	return resp
}

func setNXDOMAIN(resp *mdns.Msg, qname string) {
	resp.Rcode = mdns.RcodeNameError
	zone := "tailnetd."
	if parts := strings.SplitN(strings.TrimSuffix(qname, "."), ".", 2); len(parts) == 2 && parts[1] != "" {
		zone = mdns.Fqdn(parts[1])
	}
	resp.Ns = []mdns.RR{
		&mdns.SOA{
			Hdr: mdns.RR_Header{
				Name:   zone,
				Rrtype: mdns.TypeSOA,
				Class:  mdns.ClassINET,
				Ttl:    5,
			},
			Ns:      "magicdns.tailnetd.",
			Mbox:    "hostmaster.tailnetd.",
			Serial:  1,
			Refresh: 60,
			Retry:   10,
			Expire:  60,
			Minttl:  5,
		},
	}
}

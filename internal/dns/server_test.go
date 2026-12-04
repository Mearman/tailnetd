package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/Mearman/tailnetd/internal/fakeip"
	"github.com/Mearman/tailnetd/internal/router"
)

type stubQueryClient struct {
	reply func(qname, qtype string) ([]byte, error)
}

func (s stubQueryClient) QueryDNS(_ context.Context, qname, qtype string) ([]byte, error) {
	return s.reply(qname, qtype)
}

func TestDNSResolutionMagicNXDOMAINAndSplitDNS(t *testing.T) {
	pool, err := fakeip.NewPool(netip.MustParsePrefix("198.18.0.0/15"), "")
	if err != nil {
		t.Fatal(err)
	}
	r := router.New([]string{"alpha", "beta"})
	r.Update(router.Snapshot{
		Name:            "alpha",
		BackendState:    "Running",
		MagicDNSSuffix:  "alpha-tail.ts.net",
		SplitDNSDomains: []string{"corp.example"},
		Peers: []router.Peer{
			{HostName: "db", DNSName: "db.alpha-tail.ts.net.", IPv4: netip.MustParseAddr("100.64.0.10"), Online: true},
		},
		Subnets: []netip.Prefix{netip.MustParsePrefix("10.32.0.0/16")},
	})
	r.Update(router.Snapshot{
		Name:           "beta",
		BackendState:   "Running",
		MagicDNSSuffix: "beta-tail.ts.net",
		Peers: []router.Peer{
			{HostName: "db", DNSName: "db.beta-tail.ts.net.", IPv4: netip.MustParseAddr("100.64.0.10"), Online: true},
			{HostName: "api", DNSName: "api.beta-tail.ts.net.", IPv4: netip.MustParseAddr("100.64.0.20"), Online: true},
		},
	})

	stub := stubQueryClient{
		reply: func(qname, _ string) ([]byte, error) {
			m := new(mdns.Msg)
			m.SetQuestion(mdns.Fqdn(qname), mdns.TypeA)
			m.Rcode = mdns.RcodeSuccess
			ip := "10.32.1.5" // Inside alpha's subnet -> wrapped as FakeIP.
			if qname == "pub.corp.example." {
				ip = "93.184.216.34" // Public IP -> passed through untouched.
			}
			m.Answer = []mdns.RR{
				&mdns.A{
					Hdr: mdns.RR_Header{Name: mdns.Fqdn(qname), Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
					A:   net.ParseIP(ip).To4(),
				},
			}
			return m.Pack()
		},
	}

	srv := NewServer("127.0.0.1:0", r, pool, func(name string) (QueryClient, bool) {
		if name == "alpha" {
			return stub, true
		}
		return nil, false
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	c := &mdns.Client{Timeout: 2 * time.Second}
	query := func(name string, qtype uint16) *mdns.Msg {
		m := new(mdns.Msg)
		m.SetQuestion(mdns.Fqdn(name), qtype)
		resp, _, err := c.Exchange(m, srv.BoundAddr())
		if err != nil {
			t.Fatalf("DNS exchange %s failed: %v", name, err)
		}
		return resp
	}

	// Colliding IPs across alpha and beta produce distinct FakeIPs.
	a1 := query("db.alpha-tail.ts.net", mdns.TypeA)
	a2 := query("db.beta-tail.ts.net", mdns.TypeA)
	if a1.Rcode != mdns.RcodeSuccess || len(a1.Answer) != 1 || a2.Rcode != mdns.RcodeSuccess || len(a2.Answer) != 1 {
		t.Fatalf("unexpected A responses: a1=%v a2=%v", a1, a2)
	}
	ip1 := a1.Answer[0].(*mdns.A).A.String()
	ip2 := a2.Answer[0].(*mdns.A).A.String()
	if ip1 == ip2 {
		t.Fatalf("db.alpha and db.beta collided on FakeIP %s", ip1)
	}

	// AAAA returns NODATA (NOERROR, 0 answers), not NXDOMAIN.
	aaaa := query("db.alpha-tail.ts.net", mdns.TypeAAAA)
	if aaaa.Rcode != mdns.RcodeSuccess || len(aaaa.Answer) != 0 {
		t.Fatalf("AAAA on IPv4 host returned Rcode=%d len=%d, want NOERROR empty", aaaa.Rcode, len(aaaa.Answer))
	}

	// Querying a beta host under alpha's suffix returns NXDOMAIN for search fallback.
	miss := query("api.alpha-tail.ts.net", mdns.TypeA)
	if miss.Rcode != mdns.RcodeNameError {
		t.Fatalf("missing host in alpha returned Rcode=%d, want NXDOMAIN", miss.Rcode)
	}

	// SplitDNS wraps tailnet subnet IPs in FakeIP while leaving public IPs untouched.
	priv := query("internal.corp.example", mdns.TypeA)
	privIP, _ := netip.ParseAddr(priv.Answer[0].(*mdns.A).A.String())
	if !pool.Contains(privIP) {
		t.Fatalf("split-DNS subnet IP %s was not wrapped into FakeIP", privIP)
	}
	pub := query("pub.corp.example", mdns.TypeA)
	if got := pub.Answer[0].(*mdns.A).A.String(); got != "93.184.216.34" {
		t.Fatalf("split-DNS public IP = %s, want 93.184.216.34", got)
	}
}

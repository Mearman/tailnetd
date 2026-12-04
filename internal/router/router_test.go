package router

import (
	"net/netip"
	"testing"
)

func TestResolveNamespacesAndCollisions(t *testing.T) {
	r := New([]string{"personal", "work"})

	r.Update(Snapshot{
		Name:            "personal",
		BackendState:    "Running",
		MagicDNSSuffix:  "personal-tail.ts.net",
		SplitDNSDomains: []string{"ts.net", "home.example.net"},
		SearchDomains:   []string{"home.example.net", "personal-tail.ts.net"},
		Peers: []Peer{
			{
				HostName: "db",
				DNSName:  "db.personal-tail.ts.net.",
				IPv4:     netip.MustParseAddr("100.64.0.10"),
				Online:   true,
			},
			{
				HostName: "nas",
				DNSName:  "nas.personal-tail.ts.net.",
				IPv4:     netip.MustParseAddr("100.64.0.20"),
				Online:   false,
			},
		},
	})

	r.Update(Snapshot{
		Name:           "work",
		BackendState:   "Running",
		MagicDNSSuffix: "work-tail.ts.net",
		Peers: []Peer{
			{
				HostName: "db",
				DNSName:  "db.work-tail.ts.net.",
				IPv4:     netip.MustParseAddr("100.64.0.10"),
				Online:   true,
			},
			{
				HostName: "nas",
				DNSName:  "nas.work-tail.ts.net.",
				IPv4:     netip.MustParseAddr("100.64.0.30"),
				Online:   true,
			},
		},
		Subnets: []netip.Prefix{
			netip.MustParsePrefix("10.32.0.0/16"),
			netip.MustParsePrefix("192.168.1.0/24"), // Overlaps local LAN below.
			netip.MustParsePrefix("100.64.0.0/10"),  // Never added via subnet routes.
		},
	})

	// Exact suffix lookup keeps colliding names apart and denies cross-tailnet fallback.
	res := r.Resolve("db.work-tail.ts.net")
	if res.Outcome != OutcomeFound || res.Tailnet != "work" || res.RealIP != netip.MustParseAddr("100.64.0.10") {
		t.Fatalf("Resolve(db.work-tail.ts.net) = %+v", res)
	}
	if miss := r.Resolve("missing.work-tail.ts.net"); miss.Outcome != OutcomeNotFound || miss.Tailnet != "work" {
		t.Fatalf("Resolve(missing.work-tail.ts.net) = %+v, want OutcomeNotFound", miss)
	}

	// Short tailnet alias works without exposing full MagicDNS suffix.
	alias := r.Resolve("db.personal")
	if alias.Outcome != OutcomeFound || alias.Tailnet != "personal" {
		t.Fatalf("Resolve(db.personal) = %+v", alias)
	}

	// Bare hostname prefers online peer across tailnets.
	bare := r.Resolve("nas")
	if bare.Outcome != OutcomeFound || bare.Tailnet != "work" || !bare.Online {
		t.Fatalf("Resolve(nas) = %+v, want online peer in work", bare)
	}

	// SplitDNS matches custom domains while ignoring ts.net catch-all.
	split := r.Resolve("svc.home.example.net")
	if split.Outcome != OutcomeSplitDNS || split.Tailnet != "personal" {
		t.Fatalf("Resolve(svc.home.example.net) = %+v", split)
	}

	// Managed domains exclude ts.net and place all MagicDNS suffixes before custom search domains.
	doms, searches := r.ManagedDomains()
	if len(searches) < 3 || searches[0] != "personal-tail.ts.net" || searches[1] != "work-tail.ts.net" || searches[2] != "home.example.net" {
		t.Fatalf("searchDomains = %v", searches)
	}
	_ = doms

	// LAN overlap and CGNAT are excluded from DesiredSubnets.
	lans := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	fake := netip.MustParsePrefix("198.18.0.0/15")
	subs := r.DesiredSubnets(fake, lans)
	if len(subs) != 1 || subs[0] != netip.MustParsePrefix("10.32.0.0/16") {
		t.Fatalf("DesiredSubnets = %v, want [10.32.0.0/16]", subs)
	}
	if tn, ok := r.RouteForIP(netip.MustParseAddr("10.32.5.4"), lans); !ok || tn != "work" {
		t.Fatalf("RouteForIP(10.32.5.4) = (%q, %v)", tn, ok)
	}
	if _, ok := r.RouteForIP(netip.MustParseAddr("192.168.1.50"), lans); ok {
		t.Fatalf("RouteForIP unexpectedly matched local LAN")
	}
}

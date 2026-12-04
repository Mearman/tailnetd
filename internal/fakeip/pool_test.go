package fakeip

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestAssignStableAndDistinctAcrossTailnets(t *testing.T) {
	persist := filepath.Join(t.TempDir(), "fakeip.json")
	p, err := NewPool(netip.MustParsePrefix("198.18.0.0/15"), persist)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Gateway().String(); got != "198.18.0.1" {
		t.Fatalf("Gateway = %s, want 198.18.0.1", got)
	}
	if got := p.Peer().String(); got != "198.18.0.2" {
		t.Fatalf("Peer = %s, want 198.18.0.2", got)
	}

	sharedIP := netip.MustParseAddr("100.64.0.10")
	t1 := Target{Tailnet: "alpha", Host: "db.alpha.ts.net.", RealIP: sharedIP}
	t2 := Target{Tailnet: "beta", Host: "db.beta.ts.net", RealIP: sharedIP}

	ip1, err := p.Assign(t1)
	if err != nil {
		t.Fatal(err)
	}
	ip1Again, err := p.Assign(Target{Tailnet: "ALPHA", Host: "DB.ALPHA.TS.NET", RealIP: sharedIP})
	if err != nil {
		t.Fatal(err)
	}
	if ip1 != ip1Again {
		t.Fatalf("repeated lookup changed FakeIP: %s != %s", ip1, ip1Again)
	}

	ip2, err := p.Assign(t2)
	if err != nil {
		t.Fatal(err)
	}
	if ip1 == ip2 {
		t.Fatalf("colliding tailnet IPs shared FakeIP %s", ip1)
	}

	// Reload from disk and verify reverse mappings remain stable.
	p2, err := NewPool(netip.MustParsePrefix("198.18.0.0/15"), persist)
	if err != nil {
		t.Fatal(err)
	}
	got1, ok := p2.Lookup(ip1)
	if !ok || got1.Tailnet != "alpha" || got1.RealIP != sharedIP {
		t.Fatalf("reloaded Lookup(%s) = (%+v, %v)", ip1, got1, ok)
	}
	got2, ok := p2.Lookup(ip2)
	if !ok || got2.Tailnet != "beta" || got2.RealIP != sharedIP {
		t.Fatalf("reloaded Lookup(%s) = (%+v, %v)", ip2, got2, ok)
	}
	ip3, err := p2.Assign(Target{Tailnet: "alpha", Host: "web.alpha.ts.net", RealIP: netip.MustParseAddr("100.64.0.11")})
	if err != nil {
		t.Fatal(err)
	}
	if ip3 == ip1 || ip3 == ip2 {
		t.Fatalf("new allocation reused existing FakeIP %s", ip3)
	}
}

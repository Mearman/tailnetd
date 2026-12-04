package tun

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestResolvectlManagerSyncIdempotentAndDrift(t *testing.T) {
	var calls []string
	dnsReported := "198.18.0.2"

	rm := NewResolvectlManager("tailnetd0", func(name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		calls = append(calls, cmd)
		if len(args) == 2 && args[0] == "dns" && args[1] == "tailnetd0" {
			return "Link 9 (tailnetd0): " + dnsReported + "\n", nil
		}
		return "", nil
	})

	peer := netip.MustParseAddr("198.18.0.2")
	domains := []string{"alpha.ts.net", "beta.ts.net", "corp.internal", "alpha"}
	searches := []string{"alpha.ts.net", "beta.ts.net", "corp.internal"}

	changed, err := rm.Sync(peer, domains, searches)
	if err != nil || !changed {
		t.Fatalf("first Sync = (%v, %v), want (true, nil)", changed, err)
	}
	wantInitial := []string{
		"resolvectl dns tailnetd0 198.18.0.2",
		"resolvectl default-route tailnetd0 false",
		"resolvectl dnssec tailnetd0 no",
		"resolvectl domain tailnetd0 alpha.ts.net beta.ts.net corp.internal ~alpha",
	}
	if !reflect.DeepEqual(calls, wantInitial) {
		t.Fatalf("initial calls = %#v, want %#v", calls, wantInitial)
	}
	if !rm.Intact(peer, domains, searches) {
		t.Fatalf("expected Intact after initial Sync")
	}

	// Second identical sync when resolvectl still reports the DNS server must be a no-op.
	calls = nil
	changed, err = rm.Sync(peer, domains, searches)
	if err != nil || changed {
		t.Fatalf("second Sync = (%v, %v), want (false, nil)", changed, err)
	}
	if !reflect.DeepEqual(calls, []string{"resolvectl dns tailnetd0"}) {
		t.Fatalf("second calls = %#v, want link probe only", calls)
	}

	// Simulate systemd-resolved restart wiping link DNS.
	dnsReported = ""
	if rm.Intact(peer, domains, searches) {
		t.Fatalf("expected Intact == false after link DNS wiped")
	}
	calls = nil
	dnsReportedAfterApply := false
	rm.run = func(name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		calls = append(calls, cmd)
		if len(args) == 3 && args[0] == "dns" && args[2] == "198.18.0.2" {
			dnsReportedAfterApply = true
			return "", nil
		}
		if len(args) == 2 && args[0] == "dns" {
			if dnsReportedAfterApply {
				return "Link 9 (tailnetd0): 198.18.0.2\n", nil
			}
			return "Link 9 (tailnetd0):\n", nil
		}
		return "", nil
	}
	changed, err = rm.Sync(peer, domains, searches)
	if err != nil || !changed {
		t.Fatalf("re-apply Sync = (%v, %v), want (true, nil)", changed, err)
	}
	if len(calls) != 5 {
		t.Fatalf("re-apply calls = %#v, want probe + 4 commands", calls)
	}

	// Sync with no domains reverts the link.
	calls = nil
	changed, err = rm.Sync(peer, nil, nil)
	if err != nil || !changed {
		t.Fatalf("empty Sync = (%v, %v), want (true, nil)", changed, err)
	}
	if !reflect.DeepEqual(calls, []string{"resolvectl revert tailnetd0"}) {
		t.Fatalf("empty Sync calls = %#v, want revert", calls)
	}
}

func TestResolvectlManagerCleanupIgnoresGoneDevice(t *testing.T) {
	rm := NewResolvectlManager("tailnetd0", func(_ string, _ ...string) (string, error) {
		return "Failed to revert interface configuration: Unknown interface tailnetd0", errors.New("exit status 1")
	})
	if err := rm.Cleanup(); err != nil {
		t.Fatalf("Cleanup returned unexpected error for gone interface: %v", err)
	}
}

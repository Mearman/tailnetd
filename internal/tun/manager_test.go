package tun

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestResolverManagerPreservesUnmanagedFiles(t *testing.T) {
	dir := t.TempDir()
	unmanaged := filepath.Join(dir, "custom.lan")
	if err := os.WriteFile(unmanaged, []byte("nameserver 192.168.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "old.ts.net")
	if err := os.WriteFile(stale, []byte(ResolverMarker+"nameserver 198.18.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rm := NewResolverManager(dir)
	gw := netip.MustParseAddr("198.18.0.1")

	changed, err := rm.Sync(gw, []string{"alpha.ts.net", "custom.lan"}, []string{"alpha.ts.net"})
	if err != nil || !changed {
		t.Fatalf("first Sync = (%v, %v), want (true, nil)", changed, err)
	}
	if !rm.Intact(gw, []string{"alpha.ts.net", "custom.lan"}, []string{"alpha.ts.net"}) {
		t.Fatalf("expected Intact after initial Sync")
	}

	// Second identical sync must be a no-op so macOS configd is not notified unnecessarily.
	changed, err = rm.Sync(gw, []string{"alpha.ts.net", "custom.lan"}, []string{"alpha.ts.net"})
	if err != nil || changed {
		t.Fatalf("second Sync = (%v, %v), want (false, nil)", changed, err)
	}

	// Stale managed file must be gone; unmanaged file must be intact.
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected stale file to be removed")
	}
	gotUnmanaged, err := os.ReadFile(unmanaged)
	if err != nil || string(gotUnmanaged) != "nameserver 192.168.1.1\n" {
		t.Fatalf("unmanaged file altered: (%q, %v)", string(gotUnmanaged), err)
	}

	if err := rm.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "alpha.ts.net")); !os.IsNotExist(err) {
		t.Fatalf("expected Cleanup to remove managed domain file")
	}
	if _, err := os.Stat(filepath.Join(dir, searchFileName)); !os.IsNotExist(err) {
		t.Fatalf("expected Cleanup to remove managed search file")
	}
	if _, err := os.Stat(unmanaged); err != nil {
		t.Fatalf("Cleanup unexpectedly removed unmanaged file: %v", err)
	}
}

type fakeRouteOps struct {
	added   []netip.Prefix
	deleted []netip.Prefix
	// lost holds routes the fake operating system no longer has, as when the kernel's routing table is rebuilt. A route
	// is present once it has been added, unless it is in lost, and AddRoute puts it back.
	lost map[netip.Prefix]bool
}

func (f *fakeRouteOps) AddRoute(_ string, dst netip.Prefix) error {
	f.added = append(f.added, dst)
	delete(f.lost, dst)
	return nil
}

func (f *fakeRouteOps) DelRoute(_ string, dst netip.Prefix) error {
	f.deleted = append(f.deleted, dst)
	return nil
}

func (f *fakeRouteOps) HasRoute(_ string, dst netip.Prefix) (bool, error) {
	return !f.lost[dst], nil
}

func TestRouteManagerDiffAndCGNATGuard(t *testing.T) {
	ops := &fakeRouteOps{}
	rm := NewRouteManager("utun9", ops)

	err := rm.Reconcile([]netip.Prefix{
		netip.MustParsePrefix("10.32.0.0/20"),
		netip.MustParsePrefix("100.64.0.0/10"), // Never allowed into tailnetd routes.
	})
	if err != nil {
		t.Fatal(err)
	}
	want1 := []netip.Prefix{netip.MustParsePrefix("10.32.0.0/20")}
	if !reflect.DeepEqual(rm.Active(), want1) || !reflect.DeepEqual(ops.added, want1) {
		t.Fatalf("after add: active=%v added=%v", rm.Active(), ops.added)
	}

	err = rm.Reconcile([]netip.Prefix{
		netip.MustParsePrefix("10.32.16.0/20"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ops.deleted, want1) {
		t.Fatalf("deleted = %v, want %v", ops.deleted, want1)
	}
	want2 := []netip.Prefix{netip.MustParsePrefix("10.32.16.0/20")}
	if !reflect.DeepEqual(rm.Active(), want2) {
		t.Fatalf("active = %v, want %v", rm.Active(), want2)
	}
}

func TestRouteManagerEnsureReinstallsALostRoute(t *testing.T) {
	fake := netip.MustParsePrefix("198.18.0.0/15")
	ops := &fakeRouteOps{lost: map[netip.Prefix]bool{}}
	rm := NewRouteManager("utun9", ops)

	if err := rm.Ensure(fake); err != nil || len(ops.added) != 0 {
		t.Fatalf("a present route was touched: err=%v added=%v", err, ops.added)
	}

	ops.lost[fake] = true
	if err := rm.Ensure(fake); err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{fake}; !reflect.DeepEqual(ops.added, want) {
		t.Fatalf("added = %v, want %v", ops.added, want)
	}
	if err := rm.Ensure(fake); err != nil || len(ops.added) != 1 {
		t.Fatalf("a route put back was added again: err=%v added=%v", err, ops.added)
	}
}

func TestRouteManagerReconcileReinstallsALostSubnetRoute(t *testing.T) {
	subnet := netip.MustParsePrefix("10.32.0.0/20")
	ops := &fakeRouteOps{lost: map[netip.Prefix]bool{}}
	rm := NewRouteManager("utun9", ops)
	if err := rm.Reconcile([]netip.Prefix{subnet}); err != nil {
		t.Fatal(err)
	}

	ops.lost[subnet] = true
	if err := rm.Reconcile([]netip.Prefix{subnet}); err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{subnet, subnet}; !reflect.DeepEqual(ops.added, want) {
		t.Fatalf("added = %v, want %v", ops.added, want)
	}
	if want := []netip.Prefix{subnet}; !reflect.DeepEqual(rm.Active(), want) {
		t.Fatalf("active = %v, want %v", rm.Active(), want)
	}
}

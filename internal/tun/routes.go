package tun

import (
	"net"
	"net/netip"
	"slices"
	"strings"
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	linkLocal   = netip.MustParsePrefix("169.254.0.0/16")
)

// RouteOps abstracts OS route mutations for unit testing without root privileges.
type RouteOps interface {
	AddRoute(ifname string, dst netip.Prefix) error
	DelRoute(ifname string, dst netip.Prefix) error
	// HasRoute reports whether the operating system routes exactly dst through ifname, which a route does not
	// after the kernel's routing table is rebuilt or another program deletes it.
	HasRoute(ifname string, dst netip.Prefix) (bool, error)
}

// RouteManager tracks and diffs advertised subnet routes installed on a utun interface.
type RouteManager struct {
	ifname string
	ops    RouteOps
	active map[netip.Prefix]struct{}
}

// NewRouteManager creates a RouteManager bound to ifname.
func NewRouteManager(ifname string, ops RouteOps) *RouteManager {
	return &RouteManager{
		ifname: ifname,
		ops:    ops,
		active: make(map[netip.Prefix]struct{}),
	}
}

// Reconcile adds missing routes and deletes withdrawn routes for desired subnets.
func (rm *RouteManager) Reconcile(desired []netip.Prefix) error {
	want := make(map[netip.Prefix]struct{}, len(desired))
	for _, p := range desired {
		p = p.Masked()
		if !p.IsValid() || !p.Addr().Is4() || p.Overlaps(cgnatPrefix) {
			continue
		}
		want[p] = struct{}{}
	}

	var firstErr error
	for p := range rm.active {
		if _, keep := want[p]; !keep {
			if err := rm.ops.DelRoute(rm.ifname, p); err != nil && firstErr == nil {
				firstErr = err
			} else {
				delete(rm.active, p)
			}
		}
	}
	for _, p := range desired {
		p = p.Masked()
		if _, need := want[p]; !need {
			continue
		}
		if _, already := rm.active[p]; already {
			if err := rm.Ensure(p); err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := rm.ops.AddRoute(rm.ifname, p); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		rm.active[p] = struct{}{}
	}
	return firstErr
}

// Ensure installs dst again if the operating system no longer routes it through the interface. It never touches a
// route that is present, so a healthy table sees no route messages, which the tailnets' network monitors would
// otherwise treat as a change.
func (rm *RouteManager) Ensure(dst netip.Prefix) error {
	ok, err := rm.ops.HasRoute(rm.ifname, dst)
	if err != nil || ok {
		return err
	}
	return rm.ops.AddRoute(rm.ifname, dst)
}

// Active returns a sorted copy of currently installed subnet routes.
func (rm *RouteManager) Active() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(rm.active))
	for p := range rm.active {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// DetectLocalLAN returns active non-tunnel IPv4 prefixes and the best local LAN IPv4 for inbound forwarding.
func DetectLocalLAN(fakePrefix netip.Prefix) (lans []netip.Prefix, primaryIP netip.Addr) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, netip.Addr{}
	}
	var fallbackIP netip.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if isIgnoredInterface(name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4, ok := netip.AddrFromSlice(ipNet.IP.To4())
			if !ok || ip4.IsLoopback() || cgnatPrefix.Contains(ip4) || linkLocal.Contains(ip4) || (fakePrefix.IsValid() && fakePrefix.Contains(ip4)) {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits == 32 && ones > 0 {
				lans = append(lans, netip.PrefixFrom(ip4, ones).Masked())
			}
			if !primaryIP.IsValid() && hasLANPrefix(name) {
				primaryIP = ip4
			} else if !fallbackIP.IsValid() {
				fallbackIP = ip4
			}
		}
	}
	if !primaryIP.IsValid() {
		primaryIP = fallbackIP
	}
	return lans, primaryIP
}

func hasLANPrefix(name string) bool {
	for _, prefix := range []string{"en", "eth", "wl"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func isIgnoredInterface(name string) bool {
	for _, prefix := range []string{
		"utun", "tun", "tap", "tailnetd", "tailscale",
		"docker", "br-", "veth", "virbr", "cni", "flannel", "wg",
		"lo", "awdl", "llw", "gif", "stf", "anpi", "ap", "p2p",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

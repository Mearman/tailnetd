package tun

import (
	"net/netip"
	"testing"
)

func TestNetmaskOf(t *testing.T) {
	for prefix, want := range map[string]string{
		"198.18.0.0/15":  "255.254.0.0",
		"10.32.0.0/20":   "255.255.240.0",
		"192.168.1.0/24": "255.255.255.0",
		"10.0.0.0/8":     "255.0.0.0",
		"1.2.3.4/32":     "255.255.255.255",
		"0.0.0.0/0":      "0.0.0.0",
	} {
		if got := netmaskOf(netip.MustParsePrefix(prefix)); got != want {
			t.Errorf("netmaskOf(%s) = %s, want %s", prefix, got, want)
		}
	}
}

// route get answers with the best match, so a missing route comes back as the default route through another interface.
const routeGetDefault = `   route to: 198.18.0.0
destination: default
       mask: default
    gateway: 10.0.0.1
  interface: en8
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`

const routeGetPresent = `   route to: 198.18.0.0
destination: 198.18.0.0
       mask: 255.254.0.0
  interface: utun10
      flags: <UP,DONE,STATIC,PRCLONING,GLOBAL>
`

const routeGetNarrower = `   route to: 198.18.0.0
destination: 198.18.0.2
       mask: 255.255.255.255
    gateway: 198.18.0.1
  interface: utun10
`

func TestRouteGetMatches(t *testing.T) {
	fake := netip.MustParsePrefix("198.18.0.0/15")
	cases := []struct {
		name, out, ifname string
		want              bool
	}{
		{"the route is there", routeGetPresent, "utun10", true},
		{"only the default route answers", routeGetDefault, "utun10", false},
		{"a narrower route to the peer answers", routeGetNarrower, "utun10", false},
		{"the route is on another interface", routeGetPresent, "utun11", false},
		{"nothing to read", "", "utun10", false},
	}
	for _, c := range cases {
		if got := routeGetMatches(c.out, c.ifname, fake); got != c.want {
			t.Errorf("%s: routeGetMatches = %v, want %v", c.name, got, c.want)
		}
	}
}

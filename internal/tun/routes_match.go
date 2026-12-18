package tun

import (
	"net/netip"
	"strings"
)

// netmaskOf returns the dotted-quad mask of an IPv4 prefix.
func netmaskOf(p netip.Prefix) string {
	bits := p.Bits()
	var m [4]byte
	for i := range m {
		switch {
		case bits >= 8:
			m[i] = 0xff
			bits -= 8
		case bits > 0:
			m[i] = byte(0xff << (8 - bits))
			bits = 0
		}
	}
	return netip.AddrFrom4(m).String()
}

// routeGetMatches reads the output of macOS route get and reports whether it describes exactly dst through ifname.
func routeGetMatches(out, ifname string, dst netip.Prefix) bool {
	var destination, mask, iface string
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "destination":
			destination = strings.TrimSpace(value)
		case "mask":
			mask = strings.TrimSpace(value)
		case "interface":
			iface = strings.TrimSpace(value)
		}
	}
	return destination == dst.Addr().String() && mask == netmaskOf(dst) && iface == ifname
}

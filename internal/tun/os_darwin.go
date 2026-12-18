//go:build darwin

package tun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

const darwinPIOffset = 4

// Device abstracts packet reads and writes on the OS tunnel interface.
type Device struct {
	raw  tun.Device
	name string
	mtu  int
}

// OpenDevice creates a macOS utun interface, configures its addresses, and installs only fakePrefix's route.
func OpenDevice(mtu int, gw, peer netip.Addr, fakePrefix netip.Prefix) (*Device, error) {
	raw, err := tun.CreateTUN("utun", mtu)
	if err != nil {
		return nil, fmt.Errorf("create utun: %w", err)
	}
	name, err := raw.Name()
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("utun name: %w", err)
	}
	if err := runCmd("/sbin/ifconfig", name, "inet", gw.String(), peer.String(), "netmask", "255.255.255.255", "mtu", fmt.Sprintf("%d", mtu), "up"); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := (DarwinRouteOps{}).AddRoute(name, fakePrefix); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &Device{raw: raw, name: name, mtu: mtu}, nil
}

// Name returns the kernel-assigned utun interface name (e.g. utun9).
func (d *Device) Name() string { return d.name }

// NewPacketScratch allocates reusable scratch buffers for ReadPackets.
func (d *Device) NewPacketScratch() ([][]byte, []int) {
	batch := max(d.raw.BatchSize(), 1)
	scratch := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range scratch {
		scratch[i] = make([]byte, darwinPIOffset+d.mtu+256)
	}
	return scratch, sizes
}

// ReadPackets reads one or more IP packets from utun into fresh slices.
func (d *Device) ReadPackets(scratch [][]byte, sizes []int) ([][]byte, error) {
	n, err := d.raw.Read(scratch, sizes, darwinPIOffset)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	pkts := make([][]byte, 0, n)
	for i := range n {
		sz := sizes[i]
		if sz <= 0 {
			continue
		}
		pkt := make([]byte, sz)
		copy(pkt, scratch[i][darwinPIOffset:darwinPIOffset+sz])
		pkts = append(pkts, pkt)
	}
	return pkts, nil
}

// WritePacket writes an IP packet to utun with the 4-byte macOS PI header headroom.
func (d *Device) WritePacket(pkt []byte) error {
	buf := make([]byte, darwinPIOffset+len(pkt))
	copy(buf[darwinPIOffset:], pkt)
	_, err := d.raw.Write([][]byte{buf}, darwinPIOffset)
	return err
}

// Close shuts down the utun device, automatically dropping its routes from the kernel table.
func (d *Device) Close() error {
	return d.raw.Close()
}

// DarwinRouteOps installs and removes IPv4 routes via /sbin/route.
type DarwinRouteOps struct{}

// AddRoute points dst at ifname.
func (DarwinRouteOps) AddRoute(ifname string, dst netip.Prefix) error {
	err := runCmd("/sbin/route", "-q", "-n", "add", "-inet", "-net", dst.String(), "-interface", ifname)
	if err != nil && strings.Contains(err.Error(), "File exists") {
		return runCmd("/sbin/route", "-q", "-n", "change", "-inet", "-net", dst.String(), "-interface", ifname)
	}
	return err
}

// HasRoute reports whether the routing table sends exactly dst through ifname. route get answers with the best
// match, which is the default route when dst is missing, so the answer's destination, mask and interface are all compared.
func (DarwinRouteOps) HasRoute(ifname string, dst netip.Prefix) (bool, error) {
	out, err := exec.Command("/sbin/route", "-n", "get", "-inet", "-net", dst.Addr().String(), "-netmask", netmaskOf(dst)).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "not in table") {
			return false, nil
		}
		return false, fmt.Errorf("route get %s: %w: %s", dst, err, strings.TrimSpace(string(out)))
	}
	return routeGetMatches(string(out), ifname, dst), nil
}

// DelRoute deletes dst from the routing table, ignoring entries already absent.
func (DarwinRouteOps) DelRoute(_ string, dst netip.Prefix) error {
	err := runCmd("/sbin/route", "-q", "-n", "delete", "-inet", "-net", dst.String())
	if err != nil && strings.Contains(err.Error(), "not in table") {
		return nil
	}
	return err
}

// NewSystemRouteOps returns the macOS RouteOps implementation.
func NewSystemRouteOps() RouteOps { return DarwinRouteOps{} }

// NewSystemDNS returns the macOS /etc/resolver DNS manager.
func NewSystemDNS(_ string) SystemDNS { return NewResolverManager("") }

// CleanupStaleDNS removes leftover marker-owned /etc/resolver files from an earlier ungraceful exit.
func CleanupStaleDNS() error { return NewResolverManager("").Cleanup() }

const scutilFlushKey = "State:/Network/Service/dev.mearman.tailnetd/DNS"

// FlushSystemDNS prompts configd to rebuild /etc/resolver state and clears macOS resolver caches.
func FlushSystemDNS() {
	setCmd := exec.Command("/usr/sbin/scutil")
	setCmd.Stdin = strings.NewReader("d.init\nd.add ServerAddresses * 198.18.0.2\nd.add SupplementalMatchDomains * search.tailnetd\nset " + scutilFlushKey + "\nquit\n")
	_ = setCmd.Run()

	rmCmd := exec.Command("/usr/sbin/scutil")
	rmCmd.Stdin = strings.NewReader("remove " + scutilFlushKey + "\nquit\n")
	_ = rmCmd.Run()

	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

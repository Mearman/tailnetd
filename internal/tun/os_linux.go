//go:build linux

package tun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

// wireguard-go uses virtioNetHdrLen = 10 bytes ahead of offset on Linux TUN devices.
const linuxTUNOffset = 16

// Subnet routes live in a dedicated policy table so tsnet's fwmark-bypassed outer
// WireGuard traffic never loops back into tailnetd0 when a peer endpoint sits inside
// an advertised subnet.
const (
	linuxRouteTable   = "53"
	linuxRulePref     = "5280"
	linuxBypassFwmark = "0x80000/0xff0000"
)

// Device abstracts packet reads and writes on the Linux TUN interface.
type Device struct {
	raw  tun.Device
	name string
	mtu  int
}

// OpenDevice creates the Linux tailnetd0 interface, assigns fakePrefix's gateway address, brings the link up, and installs the policy rule for tailnetd's subnet table.
func OpenDevice(mtu int, gw, _ netip.Addr, fakePrefix netip.Prefix) (*Device, error) {
	_ = runCmd("ip", "-4", "rule", "del", "pref", linuxRulePref)
	_ = runCmd("ip", "-4", "route", "flush", "table", linuxRouteTable)

	raw, err := tun.CreateTUN("tailnetd0", mtu)
	if err != nil {
		return nil, fmt.Errorf("create tun: %w", err)
	}
	name, err := raw.Name()
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("tun name: %w", err)
	}
	cidr := fmt.Sprintf("%s/%d", gw.String(), fakePrefix.Bits())
	if err := runCmd("ip", "addr", "replace", cidr, "dev", name); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := runCmd("ip", "link", "set", "dev", name, "mtu", fmt.Sprintf("%d", mtu), "up"); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := runCmd("ip", "-4", "rule", "add", "pref", linuxRulePref, "not", "fwmark", linuxBypassFwmark, "lookup", linuxRouteTable); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &Device{raw: raw, name: name, mtu: mtu}, nil
}

// Name returns the kernel TUN interface name (e.g. tailnetd0).
func (d *Device) Name() string { return d.name }

// NewPacketScratch allocates batch-sized scratch buffers for ReadPackets.
func (d *Device) NewPacketScratch() ([][]byte, []int) {
	batch := max(d.raw.BatchSize(), 1)
	scratch := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range scratch {
		scratch[i] = make([]byte, linuxTUNOffset+d.mtu+256)
	}
	return scratch, sizes
}

// ReadPackets reads one or more IP packets from the TUN device into fresh slices.
func (d *Device) ReadPackets(scratch [][]byte, sizes []int) ([][]byte, error) {
	n, err := d.raw.Read(scratch, sizes, linuxTUNOffset)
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
		copy(pkt, scratch[i][linuxTUNOffset:linuxTUNOffset+sz])
		pkts = append(pkts, pkt)
	}
	return pkts, nil
}

// WritePacket writes an IP packet to the TUN device with virtio headroom.
func (d *Device) WritePacket(pkt []byte) error {
	buf := make([]byte, linuxTUNOffset+len(pkt))
	copy(buf[linuxTUNOffset:], pkt)
	_, err := d.raw.Write([][]byte{buf}, linuxTUNOffset)
	return err
}

// Close flushes tailnetd's policy routing table and rule, then shuts down the TUN device.
func (d *Device) Close() error {
	_ = runCmd("ip", "-4", "route", "flush", "table", linuxRouteTable)
	_ = runCmd("ip", "-4", "rule", "del", "pref", linuxRulePref)
	return d.raw.Close()
}

// LinuxRouteOps installs and removes IPv4 routes via iproute2.
type LinuxRouteOps struct{}

// AddRoute points dst at ifname in tailnetd's policy routing table.
func (LinuxRouteOps) AddRoute(ifname string, dst netip.Prefix) error {
	return runCmd("ip", "-4", "route", "replace", dst.String(), "dev", ifname, "table", linuxRouteTable)
}

// HasRoute reports whether tailnetd's policy routing table routes exactly dst through ifname.
func (LinuxRouteOps) HasRoute(ifname string, dst netip.Prefix) (bool, error) {
	out, err := exec.Command("ip", "-4", "route", "show", dst.String(), "dev", ifname, "table", linuxRouteTable).Output()
	if err != nil {
		return false, fmt.Errorf("ip route show %s: %w", dst, err)
	}
	return strings.TrimSpace(string(out)) != "", nil
}

// DelRoute deletes dst from ifname in tailnetd's policy routing table, ignoring routes or interfaces already absent.
func (LinuxRouteOps) DelRoute(ifname string, dst netip.Prefix) error {
	err := runCmd("ip", "-4", "route", "del", dst.String(), "dev", ifname, "table", linuxRouteTable)
	if err != nil && (strings.Contains(err.Error(), "No such process") || strings.Contains(err.Error(), "cannot find device")) {
		return nil
	}
	return err
}

// NewSystemRouteOps returns the Linux RouteOps implementation.
func NewSystemRouteOps() RouteOps { return LinuxRouteOps{} }

// NewSystemDNS returns the systemd-resolved DNS manager for ifname.
func NewSystemDNS(ifname string) SystemDNS { return NewResolvectlManager(ifname, nil) }

// CleanupStaleDNS is a no-op on Linux because link DNS is torn down when the TUN device closes.
func CleanupStaleDNS() error { return nil }

// FlushSystemDNS flushes systemd-resolved caches after topology changes.
func FlushSystemDNS() {
	_ = exec.Command("resolvectl", "flush-caches").Run()
}

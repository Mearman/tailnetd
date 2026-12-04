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

// ReadPacket reads a single IP packet from utun into a fresh slice.
func (d *Device) ReadPacket(scratch [][]byte, sizes []int) ([]byte, error) {
	n, err := d.raw.Read(scratch, sizes, darwinPIOffset)
	if err != nil {
		return nil, err
	}
	if n == 0 || sizes[0] <= 0 {
		return nil, nil
	}
	pkt := make([]byte, sizes[0])
	copy(pkt, scratch[0][darwinPIOffset:darwinPIOffset+sizes[0]])
	return pkt, nil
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

// NewPacketScratch allocates reusable scratch buffers for ReadPacket.
func NewPacketScratch(mtu int) ([][]byte, []int) {
	buf := make([]byte, darwinPIOffset+mtu+256)
	return [][]byte{buf}, []int{0}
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

// DelRoute deletes dst from the routing table, ignoring entries already absent.
func (DarwinRouteOps) DelRoute(_ string, dst netip.Prefix) error {
	err := runCmd("/sbin/route", "-q", "-n", "delete", "-inet", "-net", dst.String())
	if err != nil && strings.Contains(err.Error(), "not in table") {
		return nil
	}
	return err
}

// FlushSystemDNS clears macOS negative and positive resolver caches after topology changes.
func FlushSystemDNS() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

func runCmd(bin string, args ...string) error {
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, msg)
		}
		return fmt.Errorf("%s %s: %w", bin, strings.Join(args, " "), err)
	}
	return nil
}

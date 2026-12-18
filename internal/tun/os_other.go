//go:build !darwin && !linux

package tun

import (
	"errors"
	"net/netip"
)

// Device is an unimplemented stub on unsupported platforms.
type Device struct{}

// OpenDevice returns an unsupported-platform error outside macOS and Linux.
func OpenDevice(_ int, _, _ netip.Addr, _ netip.Prefix) (*Device, error) {
	return nil, errors.New("tun driver is supported on macOS and Linux only")
}

// Name returns an empty interface name.
func (*Device) Name() string { return "" }

// NewPacketScratch allocates empty scratch slices on unsupported platforms.
func (*Device) NewPacketScratch() ([][]byte, []int) { return nil, nil }

// ReadPackets is unsupported outside macOS and Linux.
func (*Device) ReadPackets(_ [][]byte, _ []int) ([][]byte, error) {
	return nil, errors.New("unsupported platform")
}

// WritePacket is unsupported outside macOS and Linux.
func (*Device) WritePacket(_ []byte) error { return errors.New("unsupported platform") }

// Close closes the stub device.
func (*Device) Close() error { return nil }

type unsupportedRouteOps struct{}

func (unsupportedRouteOps) AddRoute(_ string, _ netip.Prefix) error {
	return errors.New("unsupported platform")
}

func (unsupportedRouteOps) HasRoute(_ string, _ netip.Prefix) (bool, error) {
	return false, errors.New("unsupported platform")
}

func (unsupportedRouteOps) DelRoute(_ string, _ netip.Prefix) error {
	return errors.New("unsupported platform")
}

// NewSystemRouteOps returns an unsupported RouteOps stub.
func NewSystemRouteOps() RouteOps { return unsupportedRouteOps{} }

// NewSystemDNS returns the resolver stub manager.
func NewSystemDNS(_ string) SystemDNS { return NewResolverManager("") }

// CleanupStaleDNS is a no-op on unsupported platforms.
func CleanupStaleDNS() error { return nil }

// FlushSystemDNS is a no-op outside macOS and Linux.
func FlushSystemDNS() {}

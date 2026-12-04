//go:build !darwin

package tun

import (
	"errors"
	"net/netip"
)

// Device is an unimplemented stub on non-macOS platforms.
type Device struct{}

// OpenDevice returns an unsupported-platform error on non-macOS systems.
func OpenDevice(_ int, _, _ netip.Addr, _ netip.Prefix) (*Device, error) {
	return nil, errors.New("tun driver is supported on macOS only")
}

// Name returns an empty interface name.
func (*Device) Name() string { return "" }

// ReadPacket is unsupported on non-macOS systems.
func (*Device) ReadPacket(_ [][]byte, _ []int) ([]byte, error) {
	return nil, errors.New("unsupported platform")
}

// WritePacket is unsupported on non-macOS systems.
func (*Device) WritePacket(_ []byte) error { return errors.New("unsupported platform") }

// Close closes the stub device.
func (*Device) Close() error { return nil }

// NewPacketScratch allocates empty scratch slices on non-macOS systems.
func NewPacketScratch(_ int) ([][]byte, []int) { return nil, nil }

// DarwinRouteOps is a no-op RouteOps stub on non-macOS platforms.
type DarwinRouteOps struct{}

// AddRoute is unsupported outside macOS.
func (DarwinRouteOps) AddRoute(_ string, _ netip.Prefix) error {
	return errors.New("unsupported platform")
}

// DelRoute is unsupported outside macOS.
func (DarwinRouteOps) DelRoute(_ string, _ netip.Prefix) error {
	return errors.New("unsupported platform")
}

// FlushSystemDNS is a no-op outside macOS.
func FlushSystemDNS() {}

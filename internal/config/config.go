// Package config loads and validates tailnetd configuration files.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

const (
	// DefaultStateDir stores persistent tsnet node state and FakeIP mappings.
	DefaultStateDir = "/var/lib/tailnetd"
	// DefaultControlSocket is the Unix domain socket path for tailnetd CLI control queries.
	DefaultControlSocket = "/var/run/tailnetd.sock"
	// DefaultFakeRange is the RFC 2544 benchmarking block used for conflict-free FakeIP allocation.
	DefaultFakeRange = "198.18.0.0/15"
	// DefaultMTU is the default packet size configured on the macOS utun device.
	DefaultMTU = 1500
)

var (
	namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	loopback    = netip.MustParsePrefix("127.0.0.0/8")
)

// Config holds the daemon settings loaded from JSON.
type Config struct {
	Hostname      string `json:"hostname"`
	StateDir      string `json:"state_dir"`
	ControlSocket string `json:"control_socket"`
	// ControlSocketGroup names an operating-system group allowed to use the control socket
	// without root; empty keeps the socket root-only.
	ControlSocketGroup string          `json:"control_socket_group,omitempty"`
	TUN                TUNConfig       `json:"tun"`
	Tailnets           []TailnetConfig `json:"tailnets"`
}

// TUNConfig configures the FakeIP tunnel interface.
type TUNConfig struct {
	FakeRange string `json:"fake_range"`
	MTU       int    `json:"mtu"`
}

// TailnetConfig configures one joined Tailscale or Headscale tailnet node.
type TailnetConfig struct {
	Name             string `json:"name"`
	Hostname         string `json:"hostname,omitempty"`
	ControlURL       string `json:"control_url,omitempty"`
	AuthKey          string `json:"auth_key,omitempty"`
	AuthKeyFile      string `json:"auth_key_file,omitempty"`
	Ephemeral        bool   `json:"ephemeral,omitempty"`
	ShieldsUp        bool   `json:"shields_up,omitempty"`
	InboundLANTarget string `json:"inbound_lan_target,omitempty"`
}

// Load reads, applies defaults to, and validates a JSON configuration file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return &cfg, nil
}

// ApplyDefaults fills omitted top-level and tunnel fields with safe defaults.
func (c *Config) ApplyDefaults() {
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	if c.ControlSocket == "" {
		c.ControlSocket = DefaultControlSocket
	}
	if c.TUN.FakeRange == "" {
		c.TUN.FakeRange = DefaultFakeRange
	}
	if c.TUN.MTU == 0 {
		c.TUN.MTU = DefaultMTU
	}
}

// Validate checks every field invariant on Config and its tailnets.
func (c *Config) Validate() error {
	prefix, err := c.TUN.FakePrefix()
	if err != nil {
		return err
	}
	if c.TUN.MTU < 576 || c.TUN.MTU > 65535 {
		return fmt.Errorf("tun.mtu %d must be between 576 and 65535", c.TUN.MTU)
	}
	if c.StateDir == "" {
		return errors.New("state_dir must not be empty")
	}
	if c.ControlSocket == "" {
		return errors.New("control_socket must not be empty")
	}
	if len(c.Tailnets) == 0 {
		return errors.New("at least one tailnet must be configured")
	}
	seen := make(map[string]struct{}, len(c.Tailnets))
	for i, tn := range c.Tailnets {
		if !namePattern.MatchString(tn.Name) {
			return fmt.Errorf("tailnets[%d].name %q must match ^[a-z0-9][a-z0-9-]*$", i, tn.Name)
		}
		if _, dup := seen[tn.Name]; dup {
			return fmt.Errorf("duplicate tailnet name %q", tn.Name)
		}
		seen[tn.Name] = struct{}{}
		if tn.InboundLANTarget != "" {
			ip, err := netip.ParseAddr(tn.InboundLANTarget)
			if err != nil || !ip.Is4() {
				return fmt.Errorf("tailnets[%d].inbound_lan_target %q must be a valid IPv4 address", i, tn.InboundLANTarget)
			}
			if ip.IsLoopback() {
				return fmt.Errorf("tailnets[%d].inbound_lan_target %q must not be loopback", i, tn.InboundLANTarget)
			}
		}
		if tn.AuthKeyFile != "" && tn.AuthKey == "" {
			if _, err := os.ReadFile(tn.AuthKeyFile); err != nil {
				return fmt.Errorf("tailnets[%d].auth_key_file %s: %w", i, tn.AuthKeyFile, err)
			}
		}
	}
	// Reserve enough host bits for gateway (.1), peer (.2), and allocated FakeIPs (>= .10).
	_ = prefix
	return nil
}

// FakePrefix parses and validates tun.fake_range as a non-overlapping IPv4 CIDR.
func (t TUNConfig) FakePrefix() (netip.Prefix, error) {
	raw := t.FakeRange
	if raw == "" {
		raw = DefaultFakeRange
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse tun.fake_range %q: %w", raw, err)
	}
	p = p.Masked()
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("tun.fake_range %q must be IPv4", raw)
	}
	if p.Bits() > 24 {
		return netip.Prefix{}, fmt.Errorf("tun.fake_range %q must be /24 or larger", raw)
	}
	if p.Overlaps(cgnatPrefix) {
		return netip.Prefix{}, fmt.Errorf("tun.fake_range %q overlaps Tailscale CGNAT 100.64.0.0/10", raw)
	}
	if p.Overlaps(loopback) {
		return netip.Prefix{}, fmt.Errorf("tun.fake_range %q overlaps loopback 127.0.0.0/8", raw)
	}
	return p, nil
}

// EffectiveHostname resolves the node name registered with the tailnet control plane.
func (c *Config) EffectiveHostname(tn TailnetConfig, osHostname string) string {
	if tn.Hostname != "" {
		return tn.Hostname
	}
	base := c.Hostname
	if base == "" {
		base = osHostname
	}
	if base == "" {
		base = "tailnetd"
	}
	return base + "-" + tn.Name
}

// ReadAuthKey returns the inline auth key or reads it from auth_key_file without logging it.
func (tn TailnetConfig) ReadAuthKey() (string, error) {
	if tn.AuthKey != "" {
		return strings.TrimSpace(tn.AuthKey), nil
	}
	if tn.AuthKeyFile == "" {
		return "", nil
	}
	raw, err := os.ReadFile(tn.AuthKeyFile)
	if err != nil {
		return "", fmt.Errorf("read auth_key_file for %s: %w", tn.Name, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadValidAndDefaults(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "authkey")
	if err := os.WriteFile(keyPath, []byte("tskey-auth-example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	raw := `{
  "hostname": "laptop",
  "tailnets": [
    {"name": "alpha"},
    {"name": "beta", "hostname": "custom-beta", "auth_key_file": "` + filepath.ToSlash(keyPath) + `"}
  ]
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.StateDir != DefaultStateDir {
		t.Fatalf("StateDir = %q, want %q", cfg.StateDir, DefaultStateDir)
	}
	if cfg.ControlSocket != DefaultControlSocket {
		t.Fatalf("ControlSocket = %q, want %q", cfg.ControlSocket, DefaultControlSocket)
	}
	if cfg.TUN.FakeRange != DefaultFakeRange {
		t.Fatalf("FakeRange = %q, want %q", cfg.TUN.FakeRange, DefaultFakeRange)
	}
	if cfg.TUN.MTU != DefaultMTU {
		t.Fatalf("MTU = %d, want %d", cfg.TUN.MTU, DefaultMTU)
	}
	if got := cfg.EffectiveHostname(cfg.Tailnets[0], "ignored"); got != "laptop-alpha" {
		t.Fatalf("EffectiveHostname(alpha) = %q, want %q", got, "laptop-alpha")
	}
	if got := cfg.EffectiveHostname(cfg.Tailnets[1], "ignored"); got != "custom-beta" {
		t.Fatalf("EffectiveHostname(beta) = %q, want %q", got, "custom-beta")
	}
	key, err := cfg.Tailnets[1].ReadAuthKey()
	if err != nil || key != "tskey-auth-example" {
		t.Fatalf("ReadAuthKey = (%q, %v), want (tskey-auth-example, nil)", key, err)
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
	}{
		{
			name: "no tailnets",
			cfg:  Config{},
		},
		{
			name: "invalid tailnet name",
			cfg:  Config{Tailnets: []TailnetConfig{{Name: "Bad_Name"}}},
		},
		{
			name: "duplicate tailnet",
			cfg:  Config{Tailnets: []TailnetConfig{{Name: "work"}, {Name: "work"}}},
		},
		{
			name: "fake range overlaps cgnat",
			cfg: Config{
				TUN:      TUNConfig{FakeRange: "100.64.0.0/16"},
				Tailnets: []TailnetConfig{{Name: "work"}},
			},
		},
		{
			name: "fake range overlaps loopback",
			cfg: Config{
				TUN:      TUNConfig{FakeRange: "127.0.0.0/16"},
				Tailnets: []TailnetConfig{{Name: "work"}},
			},
		},
		{
			name: "fake range too small",
			cfg: Config{
				TUN:      TUNConfig{FakeRange: "198.18.0.0/28"},
				Tailnets: []TailnetConfig{{Name: "work"}},
			},
		},
		{
			name: "bad mtu",
			cfg: Config{
				TUN:      TUNConfig{MTU: 200},
				Tailnets: []TailnetConfig{{Name: "work"}},
			},
		},
		{
			name: "loopback inbound target",
			cfg:  Config{Tailnets: []TailnetConfig{{Name: "work", InboundLANTarget: "127.0.0.1"}}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.ApplyDefaults()
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("Validate() succeeded unexpectedly for %s", tc.name)
			}
		})
	}
}

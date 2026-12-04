package tun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// SystemDNS abstracts platform DNS registration and teardown for tailnetd's FakeIP resolver.
type SystemDNS interface {
	Sync(serverIP netip.Addr, domains, searchDomains []string) (bool, error)
	Intact(serverIP netip.Addr, domains, searchDomains []string) bool
	Cleanup() error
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

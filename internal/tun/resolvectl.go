package tun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
)

// CmdRunner executes a command and returns its combined output for testing without root privileges.
type CmdRunner func(name string, args ...string) (string, error)

// ResolvectlManager manages per-link DNS routing and search domains through systemd-resolved.
type ResolvectlManager struct {
	ifname string
	run    CmdRunner

	mu             sync.Mutex
	configured     bool
	lastServer     netip.Addr
	lastDomainArgs []string
}

// NewResolvectlManager creates a ResolvectlManager bound to ifname.
func NewResolvectlManager(ifname string, run CmdRunner) *ResolvectlManager {
	if run == nil {
		run = defaultCmdRunner
	}
	return &ResolvectlManager{
		ifname: ifname,
		run:    run,
	}
}

func defaultCmdRunner(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// Sync configures systemd-resolved DNS and domains for the tunnel link when state changed or drifted.
func (rm *ResolvectlManager) Sync(serverIP netip.Addr, domains, searchDomains []string) (bool, error) {
	wantArgs := buildResolvectlDomains(domains, searchDomains)

	rm.mu.Lock()
	defer rm.mu.Unlock()

	if len(wantArgs) == 0 {
		if !rm.configured {
			return false, nil
		}
		if err := rm.revertLocked(); err != nil {
			return false, err
		}
		rm.configured = false
		rm.lastServer = netip.Addr{}
		rm.lastDomainArgs = nil
		return true, nil
	}

	if rm.configured && rm.lastServer == serverIP && slices.Equal(rm.lastDomainArgs, wantArgs) && rm.linkHasServerLocked(serverIP) {
		return false, nil
	}

	if out, err := rm.run("resolvectl", "dns", rm.ifname, serverIP.String()); err != nil {
		return false, formatCmdErr("resolvectl dns", err, out)
	}
	if out, err := rm.run("resolvectl", "default-route", rm.ifname, "false"); err != nil {
		return false, formatCmdErr("resolvectl default-route", err, out)
	}
	if out, err := rm.run("resolvectl", "dnssec", rm.ifname, "no"); err != nil {
		return false, formatCmdErr("resolvectl dnssec", err, out)
	}
	args := append([]string{"domain", rm.ifname}, wantArgs...)
	if out, err := rm.run("resolvectl", args...); err != nil {
		return false, formatCmdErr("resolvectl domain", err, out)
	}

	rm.configured = true
	rm.lastServer = serverIP
	rm.lastDomainArgs = wantArgs
	return true, nil
}

// Intact reports whether systemd-resolved still has the expected server and domain configuration for the link.
func (rm *ResolvectlManager) Intact(serverIP netip.Addr, domains, searchDomains []string) bool {
	wantArgs := buildResolvectlDomains(domains, searchDomains)

	rm.mu.Lock()
	defer rm.mu.Unlock()

	if len(wantArgs) == 0 {
		return !rm.configured
	}
	if !rm.configured || rm.lastServer != serverIP || !slices.Equal(rm.lastDomainArgs, wantArgs) {
		return false
	}
	return rm.linkHasServerLocked(serverIP)
}

// Cleanup reverts systemd-resolved configuration on the tunnel link.
func (rm *ResolvectlManager) Cleanup() error {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	err := rm.revertLocked()
	rm.configured = false
	rm.lastServer = netip.Addr{}
	rm.lastDomainArgs = nil
	return err
}

func (rm *ResolvectlManager) revertLocked() error {
	if rm.ifname == "" {
		return nil
	}
	out, err := rm.run("resolvectl", "revert", rm.ifname)
	if err != nil {
		msg := out + " " + err.Error()
		if strings.Contains(msg, "No such device") || strings.Contains(msg, "Unknown interface") {
			return nil
		}
		return formatCmdErr("resolvectl revert", err, out)
	}
	return nil
}

func (rm *ResolvectlManager) linkHasServerLocked(serverIP netip.Addr) bool {
	if rm.ifname == "" {
		return false
	}
	out, err := rm.run("resolvectl", "dns", rm.ifname)
	if err != nil {
		return false
	}
	return slices.Contains(strings.Fields(out), serverIP.String())
}

// buildResolvectlDomains orders search domains first (without "~") followed by routing-only domains prefixed with "~".
func buildResolvectlDomains(domains, searchDomains []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(domains)+len(searchDomains))
	for _, dom := range searchDomains {
		norm := normaliseDomain(dom)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	for _, dom := range domains {
		norm := normaliseDomain(dom)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, "~"+norm)
	}
	return out
}

func normaliseDomain(dom string) string {
	dom = strings.TrimSpace(dom)
	dom = strings.TrimPrefix(dom, "~")
	dom = strings.TrimSuffix(dom, ".")
	if dom == "" || strings.ContainsAny(dom, "/\\ \t\r\n") {
		return ""
	}
	return dom
}

func formatCmdErr(op string, err error, out string) error {
	msg := strings.TrimSpace(out)
	if msg != "" {
		return fmt.Errorf("%s: %w: %s", op, err, msg)
	}
	return fmt.Errorf("%s: %w", op, err)
}

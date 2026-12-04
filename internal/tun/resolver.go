package tun

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DefaultResolverDir is the macOS per-domain resolver directory.
	DefaultResolverDir = "/etc/resolver"
	// ResolverMarker identifies files owned by tailnetd so unmanaged files are never modified or removed.
	ResolverMarker   = "# managed by tailnetd; removed on exit\n"
	searchFileName   = "search.tailnetd"
	searchOrderValue = "100"
)

// ResolverManager maintains marker-owned per-domain resolver files on macOS.
type ResolverManager struct {
	dir string
}

// NewResolverManager returns a ResolverManager operating on dir (defaults to /etc/resolver).
func NewResolverManager(dir string) *ResolverManager {
	if dir == "" {
		dir = DefaultResolverDir
	}
	return &ResolverManager{dir: dir}
}

// Sync reconciles resolver files for domains and searchDomains, leaving unmanaged files untouched.
// Returns true if any managed file was created, updated, or deleted.
func (rm *ResolverManager) Sync(serverIP netip.Addr, domains, searchDomains []string) (bool, error) {
	if err := os.MkdirAll(rm.dir, 0o755); err != nil {
		return false, fmt.Errorf("mkdir %s: %w", rm.dir, err)
	}
	changed := false
	keep := make(map[string]bool)

	if len(searchDomains) > 0 {
		keep[searchFileName] = true
		body := []byte(ResolverMarker + "search " + strings.Join(searchDomains, " ") + "\n")
		wrote, err := rm.writeManaged(searchFileName, body)
		if err != nil {
			return changed, err
		}
		if wrote {
			changed = true
		}
	}

	perDomain := []byte(fmt.Sprintf("%snameserver %s\nsearch_order %s\n", ResolverMarker, serverIP.String(), searchOrderValue))
	for _, dom := range domains {
		if dom == "" || dom == searchFileName || strings.ContainsAny(dom, "/\\ \t\r\n") {
			continue
		}
		keep[dom] = true
		wrote, err := rm.writeManaged(dom, perDomain)
		if err != nil {
			return changed, err
		}
		if wrote {
			changed = true
		}
	}

	removed, err := rm.cleanupExcept(keep)
	if err != nil {
		return changed, err
	}
	return changed || removed, nil
}

// Intact reports whether every expected managed file exists with matching content.
func (rm *ResolverManager) Intact(serverIP netip.Addr, domains, searchDomains []string) bool {
	if len(searchDomains) > 0 {
		want := []byte(ResolverMarker + "search " + strings.Join(searchDomains, " ") + "\n")
		cur, err := os.ReadFile(filepath.Join(rm.dir, searchFileName))
		if err != nil {
			return false
		}
		if bytes.HasPrefix(cur, []byte(ResolverMarker)) && !bytes.Equal(cur, want) {
			return false
		}
	}
	wantDom := []byte(fmt.Sprintf("%snameserver %s\nsearch_order %s\n", ResolverMarker, serverIP.String(), searchOrderValue))
	for _, dom := range domains {
		if dom == "" || dom == searchFileName || strings.ContainsAny(dom, "/\\ \t\r\n") {
			continue
		}
		cur, err := os.ReadFile(filepath.Join(rm.dir, dom))
		if err != nil {
			return false
		}
		if bytes.HasPrefix(cur, []byte(ResolverMarker)) && !bytes.Equal(cur, wantDom) {
			return false
		}
	}
	return true
}

// Cleanup removes all marker-owned resolver files from dir.
func (rm *ResolverManager) Cleanup() error {
	_, err := rm.cleanupExcept(nil)
	return err
}

func (rm *ResolverManager) writeManaged(name string, want []byte) (bool, error) {
	path := filepath.Join(rm.dir, name)
	cur, err := os.ReadFile(path)
	if err == nil {
		// Never clobber files that were not created by tailnetd.
		if !bytes.HasPrefix(cur, []byte(ResolverMarker)) {
			return false, nil
		}
		// Skip writing identical content so macOS configd does not fire unnecessary network change notices.
		if bytes.Equal(cur, want) {
			return false, nil
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}
	tmp, err := os.CreateTemp(rm.dir, ".tailnetd.tmp-*")
	if err != nil {
		return false, fmt.Errorf("create temp resolver %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(want); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("write resolver %s: %w", path, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("chmod resolver %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close resolver %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return false, fmt.Errorf("rename resolver %s: %w", path, err)
	}
	cleanupTmp = false
	return true, nil
}

func (rm *ResolverManager) cleanupExcept(keep map[string]bool) (bool, error) {
	entries, err := os.ReadDir(rm.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	removed := false
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || (keep != nil && keep[entry.Name()]) {
			continue
		}
		path := filepath.Join(rm.dir, entry.Name())
		cur, err := os.ReadFile(path)
		if err != nil || !bytes.HasPrefix(cur, []byte(ResolverMarker)) {
			continue
		}
		if err := os.Remove(path); err == nil {
			removed = true
		}
	}
	return removed, nil
}

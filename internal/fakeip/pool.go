// Package fakeip assigns stable synthetic IPv4 addresses from an isolated prefix.
package fakeip

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Target identifies the tailnet destination represented by a FakeIP.
type Target struct {
	Tailnet string     `json:"tailnet"`
	Host    string     `json:"host"`
	RealIP  netip.Addr `json:"real_ip"`
}

type poolFile struct {
	Entries []persistedEntry `json:"entries"`
}

type persistedEntry struct {
	FakeIP netip.Addr `json:"fake_ip"`
	Target Target     `json:"target"`
}

// Pool manages bidirectional mappings between synthetic IPv4 addresses and tailnet targets.
type Pool struct {
	prefix  netip.Prefix
	gateway netip.Addr
	peer    netip.Addr
	start   uint32
	end     uint32

	mu       sync.RWMutex
	next     uint32
	byTarget map[Target]netip.Addr
	byIP     map[netip.Addr]Target
	persist  string
}

// NewPool constructs a FakeIP pool inside prefix (IPv4, /24 or larger).
// Gateway is base+1, peer is base+2, and allocated addresses begin at base+10.
func NewPool(prefix netip.Prefix, persistPath string) (*Pool, error) {
	prefix = prefix.Masked()
	if !prefix.Addr().Is4() {
		return nil, fmt.Errorf("fakeip prefix %s must be IPv4", prefix)
	}
	if prefix.Bits() > 24 {
		return nil, fmt.Errorf("fakeip prefix %s must be /24 or larger", prefix)
	}
	base := binary.BigEndian.Uint32(prefix.Addr().AsSlice())
	hostBits := 32 - prefix.Bits()
	size := uint64(1) << hostBits
	start := base + 10
	end := uint32(uint64(base) + size - 2) // Exclude network and broadcast addresses.
	if uint64(start) > uint64(end) {
		return nil, fmt.Errorf("fakeip prefix %s has no allocatable range", prefix)
	}
	p := &Pool{
		prefix:   prefix,
		gateway:  u32ToAddr(base + 1),
		peer:     u32ToAddr(base + 2),
		start:    start,
		end:      end,
		next:     start,
		byTarget: make(map[Target]netip.Addr),
		byIP:     make(map[netip.Addr]Target),
		persist:  persistPath,
	}
	if persistPath != "" {
		if err := p.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return p, nil
}

// Prefix returns the masked CIDR prefix managed by this pool.
func (p *Pool) Prefix() netip.Prefix { return p.prefix }

// Gateway returns the local TUN/DNS interface address (base+1).
func (p *Pool) Gateway() netip.Addr { return p.gateway }

// Peer returns the remote TUN point-to-point placeholder address (base+2).
func (p *Pool) Peer() netip.Addr { return p.peer }

// Contains reports whether addr lies inside the managed FakeIP prefix.
func (p *Pool) Contains(addr netip.Addr) bool {
	return addr.Is4() && p.prefix.Contains(addr)
}

// Assign returns an existing FakeIP for target or allocates and persists a new one.
func (p *Pool) Assign(t Target) (netip.Addr, error) {
	norm, err := normaliseTarget(t)
	if err != nil {
		return netip.Addr{}, err
	}

	p.mu.RLock()
	if ip, ok := p.byTarget[norm]; ok {
		p.mu.RUnlock()
		return ip, nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	if ip, ok := p.byTarget[norm]; ok {
		return ip, nil
	}
	total := uint64(p.end-p.start) + 1
	for range total {
		candidate := u32ToAddr(p.next)
		p.next++
		if p.next > p.end {
			p.next = p.start
		}
		if _, used := p.byIP[candidate]; used {
			continue
		}
		p.byTarget[norm] = candidate
		p.byIP[candidate] = norm
		if p.persist != "" {
			if err := p.saveLocked(); err != nil {
				delete(p.byTarget, norm)
				delete(p.byIP, candidate)
				return netip.Addr{}, err
			}
		}
		return candidate, nil
	}
	return netip.Addr{}, fmt.Errorf("fakeip pool %s exhausted", p.prefix)
}

// Lookup resolves a synthetic IPv4 address back to its destination target.
func (p *Pool) Lookup(addr netip.Addr) (Target, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	t, ok := p.byIP[addr]
	return t, ok
}

func normaliseTarget(t Target) (Target, error) {
	t.Tailnet = strings.ToLower(strings.TrimSpace(t.Tailnet))
	t.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t.Host), "."))
	if t.Tailnet == "" {
		return Target{}, errors.New("fakeip target tailnet must not be empty")
	}
	if !t.RealIP.IsValid() || !t.RealIP.Is4() {
		return Target{}, fmt.Errorf("fakeip target real_ip %v must be valid IPv4", t.RealIP)
	}
	return t, nil
}

func (p *Pool) load() error {
	raw, err := os.ReadFile(p.persist)
	if err != nil {
		return err
	}
	var pf poolFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return fmt.Errorf("decode fakeip state %s: %w", p.persist, err)
	}
	var maxIP uint32
	for _, entry := range pf.Entries {
		if !entry.FakeIP.Is4() {
			continue
		}
		v := addrToU32(entry.FakeIP)
		if v < p.start || v > p.end {
			continue
		}
		norm, err := normaliseTarget(entry.Target)
		if err != nil {
			continue
		}
		p.byTarget[norm] = entry.FakeIP
		p.byIP[entry.FakeIP] = norm
		if v > maxIP {
			maxIP = v
		}
	}
	if maxIP >= p.start && maxIP < p.end {
		p.next = maxIP + 1
	}
	return nil
}

func (p *Pool) saveLocked() error {
	dir := filepath.Dir(p.persist)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	entries := make([]persistedEntry, 0, len(p.byIP))
	for ip, t := range p.byIP {
		entries = append(entries, persistedEntry{FakeIP: ip, Target: t})
	}
	sort.Slice(entries, func(i, j int) bool {
		return addrToU32(entries[i].FakeIP) < addrToU32(entries[j].FakeIP)
	})
	raw, err := json.MarshalIndent(poolFile{Entries: entries}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fakeip-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, p.persist)
}

func u32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func addrToU32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

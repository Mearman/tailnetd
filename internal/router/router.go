// Package router maps tailnet names, MagicDNS suffixes, SplitDNS domains, and subnets.
package router

import (
	"net/netip"
	"slices"
	"strings"
	"sync"

	"tailscale.com/ipn"
)

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	loopbackPrefix = netip.MustParsePrefix("127.0.0.0/8")
)

// Outcome classifies how a DNS query maps onto configured tailnets.
type Outcome int

const (
	// OutcomeNotFound indicates the query matched a tailnet namespace but no host exists.
	OutcomeNotFound Outcome = iota
	// OutcomeFound indicates a direct peer or self host match with an IPv4 address.
	OutcomeFound
	// OutcomeSplitDNS indicates the query belongs to a tailnet's split-DNS resolver.
	OutcomeSplitDNS
	// OutcomeTemporaryError indicates the owning tailnet is temporarily unavailable.
	OutcomeTemporaryError
	// OutcomeNoData indicates a host exists in the tailnet without a matching IPv4 address.
	OutcomeNoData
)

// Peer describes a single tailnet device.
type Peer struct {
	HostName      string
	DNSName       string
	IPv4          netip.Addr
	IPv6          netip.Addr
	Online        bool
	PrimaryRoutes []netip.Prefix
}

// Snapshot is the current state reported by one tailnet node.
type Snapshot struct {
	Name            string
	BackendState    string
	AuthURL         string
	MagicDNSSuffix  string
	SplitDNSDomains []string
	SearchDomains   []string
	Self            *Peer
	Peers           []Peer
	Subnets         []netip.Prefix
}

// Resolution describes the router's decision for a DNS name.
type Resolution struct {
	Outcome       Outcome
	Tailnet       string
	CanonicalHost string
	RealIP        netip.Addr
	Online        bool
}

// LookupDebug exposes diagnostic details for `tailnetd resolve`.
type LookupDebug struct {
	Query         string     `json:"query"`
	Outcome       string     `json:"outcome"`
	Tailnet       string     `json:"tailnet,omitempty"`
	CanonicalHost string     `json:"canonical_host,omitempty"`
	RealIP        netip.Addr `json:"real_ip,omitempty"`
	FakeIP        netip.Addr `json:"fake_ip,omitempty"`
}

type indexedTailnet struct {
	name            string
	backendState    string
	connected       bool
	suffix          string
	splitDomains    []string
	searchDomains   []string
	peers           []Peer
	byFQDN          map[string]Peer
	byShort         map[string]Peer
	subnets         []netip.Prefix
	peerIPv4Set     map[netip.Addr]struct{}
	initialReceived bool
}

// Router holds synchronised state across all tailnets in priority order.
type Router struct {
	mu       sync.RWMutex
	order    []string
	tailnets map[string]*indexedTailnet
}

// New creates a Router preserving the priority order of tailnetNames.
func New(tailnetNames []string) *Router {
	r := &Router{
		order:    make([]string, len(tailnetNames)),
		tailnets: make(map[string]*indexedTailnet, len(tailnetNames)),
	}
	for i, name := range tailnetNames {
		n := strings.ToLower(name)
		r.order[i] = n
		r.tailnets[n] = &indexedTailnet{
			name:        n,
			byFQDN:      make(map[string]Peer),
			byShort:     make(map[string]Peer),
			peerIPv4Set: make(map[netip.Addr]struct{}),
		}
	}
	return r
}

// Update replaces the cached routing state for snap.Name.
func (r *Router) Update(snap Snapshot) {
	name := strings.ToLower(snap.Name)
	it := &indexedTailnet{
		name:            name,
		backendState:    snap.BackendState,
		connected:       snap.BackendState == ipn.Running.String(),
		suffix:          normaliseDomain(snap.MagicDNSSuffix),
		byFQDN:          make(map[string]Peer),
		byShort:         make(map[string]Peer),
		peerIPv4Set:     make(map[netip.Addr]struct{}),
		initialReceived: true,
	}

	seenSplit := make(map[string]struct{})
	for _, dom := range snap.SplitDNSDomains {
		d := normaliseDomain(dom)
		if d == "" || d == "ts.net" || d == "local" || d == it.suffix {
			continue
		}
		if _, ok := seenSplit[d]; ok {
			continue
		}
		seenSplit[d] = struct{}{}
		it.splitDomains = append(it.splitDomains, d)
	}

	seenSearch := make(map[string]struct{})
	for _, dom := range snap.SearchDomains {
		d := normaliseDomain(dom)
		if d == "" || d == "ts.net" || d == "local" {
			continue
		}
		if _, ok := seenSearch[d]; ok {
			continue
		}
		seenSearch[d] = struct{}{}
		it.searchDomains = append(it.searchDomains, d)
	}

	addPeer := func(p Peer) {
		p.DNSName = normaliseDomain(p.DNSName)
		p.HostName = strings.ToLower(strings.TrimSpace(p.HostName))
		it.peers = append(it.peers, p)
		if p.DNSName != "" {
			it.byFQDN[p.DNSName] = p
			if short, _, ok := strings.Cut(p.DNSName, "."); ok && short != "" {
				it.byShort[short] = p
			}
		} else if p.HostName != "" {
			it.byShort[p.HostName] = p
		}
		if p.IPv4.Is4() {
			it.peerIPv4Set[p.IPv4] = struct{}{}
		}
	}

	if snap.Self != nil {
		addPeer(*snap.Self)
	}
	for _, p := range snap.Peers {
		addPeer(p)
	}

	seenSub := make(map[netip.Prefix]struct{})
	for _, pfx := range snap.Subnets {
		pfx = pfx.Masked()
		if !pfx.IsValid() || !pfx.Addr().Is4() || pfx.Bits() == 0 {
			continue
		}
		if _, ok := seenSub[pfx]; ok {
			continue
		}
		seenSub[pfx] = struct{}{}
		it.subnets = append(it.subnets, pfx)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.tailnets[name]; !exists {
		r.order = append(r.order, name)
	}
	r.tailnets[name] = it
}

// Resolve determines how a DNS query name maps across the configured tailnets.
func (r *Router) Resolve(qname string) Resolution {
	q := normaliseDomain(qname)
	if q == "" {
		return Resolution{Outcome: OutcomeNotFound}
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	// 1. Exact MagicDNS suffix ownership (e.g. host.tailnet-abc.ts.net).
	for _, name := range r.order {
		it := r.tailnets[name]
		if it.suffix == "" || !matchesSuffix(q, it.suffix) {
			continue
		}
		if !it.connected {
			return Resolution{Outcome: OutcomeTemporaryError, Tailnet: it.name}
		}
		return resolveInTailnet(it, q, q)
	}

	// 2. Short tailnet alias ownership (e.g. host.personal or host.work).
	for _, name := range r.order {
		it := r.tailnets[name]
		if !matchesSuffix(q, it.name) || q == it.name {
			continue
		}
		if !it.connected {
			return Resolution{Outcome: OutcomeTemporaryError, Tailnet: it.name}
		}
		label := strings.TrimSuffix(q, "."+it.name)
		fqdn := label
		if it.suffix != "" && !strings.Contains(label, ".") {
			fqdn = label + "." + it.suffix
		}
		return resolveInTailnet(it, fqdn, label)
	}

	// 3. SplitDNS domains (pick longest matching domain suffix, tie-break by config order).
	var bestTailnet string
	var bestDomainLen int
	var bestConnected bool
	for _, name := range r.order {
		it := r.tailnets[name]
		for _, dom := range it.splitDomains {
			if matchesSuffix(q, dom) && len(dom) > bestDomainLen {
				bestTailnet = it.name
				bestDomainLen = len(dom)
				bestConnected = it.connected
			}
		}
	}
	if bestTailnet != "" {
		if !bestConnected {
			return Resolution{Outcome: OutcomeTemporaryError, Tailnet: bestTailnet}
		}
		return Resolution{
			Outcome:       OutcomeSplitDNS,
			Tailnet:       bestTailnet,
			CanonicalHost: q,
		}
	}

	// 4. Bare single-label hostname fallback across tailnets.
	if !strings.Contains(q, ".") {
		var offlineMatch *Resolution
		startingExists := false
		for _, name := range r.order {
			it := r.tailnets[name]
			if !it.connected {
				if it.backendState == "" || it.backendState == ipn.Starting.String() || it.backendState == ipn.NoState.String() {
					startingExists = true
				}
				continue
			}
			res := resolveInTailnet(it, "", q)
			if res.Outcome == OutcomeFound {
				if res.Online {
					return res
				}
				if offlineMatch == nil {
					copyRes := res
					offlineMatch = &copyRes
				}
			}
		}
		if offlineMatch != nil {
			return *offlineMatch
		}
		if startingExists {
			return Resolution{Outcome: OutcomeTemporaryError}
		}
	}

	return Resolution{Outcome: OutcomeNotFound}
}

func resolveInTailnet(it *indexedTailnet, fqdn, short string) Resolution {
	if fqdn != "" {
		if p, ok := it.byFQDN[fqdn]; ok {
			return peerResolution(it.name, p)
		}
	}
	if short != "" && !strings.Contains(short, ".") {
		if p, ok := it.byShort[short]; ok {
			return peerResolution(it.name, p)
		}
	}
	return Resolution{Outcome: OutcomeNotFound, Tailnet: it.name}
}

func peerResolution(tailnet string, p Peer) Resolution {
	host := p.DNSName
	if host == "" {
		host = p.HostName
	}
	if !p.IPv4.Is4() {
		return Resolution{
			Outcome:       OutcomeNoData,
			Tailnet:       tailnet,
			CanonicalHost: host,
			Online:        p.Online,
		}
	}
	return Resolution{
		Outcome:       OutcomeFound,
		Tailnet:       tailnet,
		CanonicalHost: host,
		RealIP:        p.IPv4,
		Online:        p.Online,
	}
}

// IsTailnetOwnedIP reports whether addr belongs to tailnet peers, CGNAT, or advertised subnets.
func (r *Router) IsTailnetOwnedIP(tailnet string, addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	if cgnatPrefix.Contains(addr) {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	it, ok := r.tailnets[strings.ToLower(tailnet)]
	if !ok {
		return false
	}
	if _, ok := it.peerIPv4Set[addr]; ok {
		return true
	}
	for _, s := range it.subnets {
		if s.Contains(addr) {
			return true
		}
	}
	return false
}

// DesiredSubnets returns deduplicated advertised IPv4 subnets excluding LAN, loopback, CGNAT, and fakePrefix overlaps.
func (r *Router) DesiredSubnets(fakePrefix netip.Prefix, localLANs []netip.Prefix) []netip.Prefix {
	r.mu.RLock()
	defer r.mu.RUnlock()

	seen := make(map[netip.Prefix]struct{})
	var out []netip.Prefix
	for _, name := range r.order {
		it := r.tailnets[name]
		if !it.connected {
			continue
		}
		for _, sub := range it.subnets {
			if sub.Overlaps(cgnatPrefix) || sub.Overlaps(loopbackPrefix) || (fakePrefix.IsValid() && sub.Overlaps(fakePrefix)) {
				continue
			}
			overlapsLAN := false
			for _, lan := range localLANs {
				if sub.Overlaps(lan) {
					overlapsLAN = true
					break
				}
			}
			if overlapsLAN {
				continue
			}
			if _, ok := seen[sub]; ok {
				continue
			}
			seen[sub] = struct{}{}
			out = append(out, sub)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// RouteForIP selects the owning tailnet for an advertised subnet IP using longest-prefix match.
func (r *Router) RouteForIP(ip netip.Addr, localLANs []netip.Prefix) (string, bool) {
	if !ip.Is4() {
		return "", false
	}
	for _, lan := range localLANs {
		if lan.Contains(ip) {
			return "", false
		}
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	bestBits := -1
	var bestTailnet string
	for _, name := range r.order {
		it := r.tailnets[name]
		if !it.connected {
			continue
		}
		for _, sub := range it.subnets {
			if sub.Contains(ip) && sub.Bits() > bestBits {
				bestBits = sub.Bits()
				bestTailnet = it.name
			}
		}
	}
	return bestTailnet, bestTailnet != ""
}

// ManagedDomains returns the /etc/resolver domain names and ordered search suffixes (capped for macOS).
func (r *Router) ManagedDomains() (domains []string, searchDomains []string) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	seenDom := make(map[string]struct{})
	addDom := func(d string) {
		if d == "" || d == "local" || d == "localhost" || d == "ts.net" {
			return
		}
		if _, ok := seenDom[d]; ok {
			return
		}
		seenDom[d] = struct{}{}
		domains = append(domains, d)
	}

	seenSearch := make(map[string]struct{})
	searchBytes := 0
	addSearch := func(d string) {
		if d == "" || d == "local" || d == "ts.net" {
			return
		}
		if _, ok := seenSearch[d]; ok {
			return
		}
		// man 5 resolver limits search lists to 6 entries and 256 characters.
		extra := len(d)
		if len(searchDomains) > 0 {
			extra++
		}
		if len(searchDomains) >= 6 || searchBytes+extra > 250 {
			return
		}
		seenSearch[d] = struct{}{}
		searchDomains = append(searchDomains, d)
		searchBytes += extra
	}

	// Place every tailnet's MagicDNS suffix ahead of custom search domains so a wildcard on one tailnet never shadows another tailnet's hosts.
	for _, name := range r.order {
		it := r.tailnets[name]
		addDom(it.name)
		addDom(it.suffix)
		addSearch(it.suffix)
		for _, sd := range it.splitDomains {
			addDom(sd)
		}
	}
	for _, name := range r.order {
		it := r.tailnets[name]
		for _, sd := range it.searchDomains {
			addSearch(sd)
		}
	}
	slices.Sort(domains)
	return domains, searchDomains
}

func normaliseDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, ".")
	return s
}

func matchesSuffix(qname, suffix string) bool {
	return qname == suffix || strings.HasSuffix(qname, "."+suffix)
}

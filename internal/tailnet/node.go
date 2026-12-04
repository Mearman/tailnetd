// Package tailnet wraps a tsnet.Server for each configured tailnet.
package tailnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"

	"github.com/Mearman/tailnetd/internal/config"
	"github.com/Mearman/tailnetd/internal/router"
)

// Options configures one Node instance.
type Options struct {
	Config        config.TailnetConfig
	Hostname      string
	StateDir      string
	InboundTarget func() (netip.Addr, bool)
	OnSnapshot    func(router.Snapshot)
	Logf          func(format string, args ...any)
}

// Node manages the lifecycle, routing snapshot, and dials for one tailnet.
type Node struct {
	name          string
	cfg           config.TailnetConfig
	hostname      string
	stateDir      string
	inboundTarget func() (netip.Addr, bool)
	onSnapshot    func(router.Snapshot)
	logf          func(format string, args ...any)

	srv                *tsnet.Server
	lc                 *local.Client
	deregisterFallback func()

	mu       sync.RWMutex
	lastSnap router.Snapshot
	authURL  string
	authCh   chan struct{}

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New constructs a Node without starting it.
func New(opts Options) (*Node, error) {
	if opts.Config.Name == "" {
		return nil, errors.New("tailnet name is required")
	}
	if opts.StateDir == "" {
		return nil, errors.New("tailnet state directory is required")
	}
	authKey, err := opts.Config.ReadAuthKey()
	if err != nil {
		return nil, err
	}
	logf := opts.Logf
	if logf == nil {
		logf = log.Printf
	}
	dir := filepath.Join(opts.StateDir, opts.Config.Name)
	srv := &tsnet.Server{
		Dir:        dir,
		Hostname:   opts.Hostname,
		Ephemeral:  opts.Config.Ephemeral,
		AuthKey:    authKey,
		ControlURL: opts.Config.ControlURL,
		Logf:       func(string, ...any) {},
		UserLogf: func(format string, args ...any) {
			logf("[%s] "+format, append([]any{opts.Config.Name}, args...)...)
		},
	}
	return &Node{
		name:          opts.Config.Name,
		cfg:           opts.Config,
		hostname:      opts.Hostname,
		stateDir:      dir,
		inboundTarget: opts.InboundTarget,
		onSnapshot:    opts.OnSnapshot,
		logf:          logf,
		srv:           srv,
		authCh:        make(chan struct{}),
		lastSnap:      router.Snapshot{Name: opts.Config.Name, BackendState: ipn.Starting.String()},
	}, nil
}

// Name returns the configured tailnet name.
func (n *Node) Name() string { return n.name }

// Start brings up the embedded tsnet backend and starts watching control-plane state.
func (n *Node) Start(ctx context.Context) error {
	if err := os.MkdirAll(n.stateDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", n.stateDir, err)
	}
	if !n.cfg.ShieldsUp {
		n.deregisterFallback = n.srv.RegisterFallbackTCPHandler(n.handleInboundTCP)
	}
	if err := n.srv.Start(); err != nil {
		return fmt.Errorf("start tsnet %s: %w", n.name, err)
	}
	lc, err := n.srv.LocalClient()
	if err != nil {
		_ = n.srv.Close()
		return fmt.Errorf("local client %s: %w", n.name, err)
	}
	n.lc = lc

	// On Darwin non-sandboxed builds, Tailscale disables RouteAll by default; turn it on explicitly so advertised subnets work.
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			RouteAll:  true,
			ShieldsUp: n.cfg.ShieldsUp,
		},
		RouteAllSet:  true,
		ShieldsUpSet: true,
	}); err != nil {
		n.logf("[%s] set preferences: %v", n.name, err)
	}

	watchCtx, cancel := context.WithCancel(ctx)
	n.cancel = cancel
	n.refreshSnapshot(watchCtx)

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.watchLoop(watchCtx)
	}()
	return nil
}

// Close stops watching and shuts down the embedded tsnet server.
func (n *Node) Close() error {
	if n.cancel != nil {
		n.cancel()
	}
	n.wg.Wait()
	if n.deregisterFallback != nil {
		n.deregisterFallback()
	}
	return n.srv.Close()
}

// Dial opens a TCP or UDP connection to address across this tailnet.
func (n *Node) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return n.srv.Dial(ctx, network, address)
}

// Ping measures real ICMP RTT to addr across this tailnet.
func (n *Node) Ping(ctx context.Context, addr netip.Addr) (time.Duration, error) {
	if n.lc == nil {
		return 0, errors.New("tailnet node not started")
	}
	res, err := n.lc.Ping(ctx, addr, tailcfg.PingICMP)
	if err != nil {
		return 0, err
	}
	if res.Err != "" {
		return 0, errors.New(res.Err)
	}
	return time.Duration(res.LatencySeconds * float64(time.Second)), nil
}

// QueryDNS executes a DNS lookup through this tailnet's internal resolver.
func (n *Node) QueryDNS(ctx context.Context, qname, qtype string) ([]byte, error) {
	if n.lc == nil {
		return nil, errors.New("tailnet node not started")
	}
	raw, _, err := n.lc.QueryDNS(ctx, qname, qtype)
	return raw, err
}

// Snapshot returns the most recently observed state for this tailnet.
func (n *Node) Snapshot() router.Snapshot {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.lastSnap
}

// StartLogin initiates an interactive browser login and waits for an auth URL when needed.
func (n *Node) StartLogin(ctx context.Context) (authURL string, state string, err error) {
	if n.lc == nil {
		return "", "", errors.New("tailnet node not started")
	}
	st, err := n.lc.Status(ctx)
	if err != nil {
		return "", "", err
	}
	if st.BackendState == ipn.Running.String() {
		return "", st.BackendState, nil
	}
	if st.AuthURL != "" {
		return st.AuthURL, st.BackendState, nil
	}
	n.mu.RLock()
	ch := n.authCh
	cached := n.authURL
	n.mu.RUnlock()
	if cached != "" {
		return cached, st.BackendState, nil
	}

	if err := n.lc.StartLoginInteractive(ctx); err != nil {
		return "", st.BackendState, err
	}

	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		select {
		case <-ch:
			n.mu.RLock()
			u := n.authURL
			s := n.lastSnap.BackendState
			ch = n.authCh
			n.mu.RUnlock()
			if u != "" || s == ipn.Running.String() {
				return u, s, nil
			}
		case <-time.After(500 * time.Millisecond):
			cur, err := n.lc.Status(waitCtx)
			if err == nil && (cur.AuthURL != "" || cur.BackendState == ipn.Running.String()) {
				return cur.AuthURL, cur.BackendState, nil
			}
		case <-waitCtx.Done():
			n.mu.RLock()
			u := n.authURL
			s := n.lastSnap.BackendState
			n.mu.RUnlock()
			return u, s, waitCtx.Err()
		}
	}
}

func (n *Node) watchLoop(ctx context.Context) {
	const mask = ipn.NotifyInitialState | ipn.NotifyInitialStatus | ipn.NotifyPeerChanges
	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		watcher, err := n.lc.WatchIPNBus(ctx, mask)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			n.logf("[%s] WatchIPNBus: %v", n.name, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 5*time.Second {
					backoff *= 2
				}
				continue
			}
		}
		backoff = 500 * time.Millisecond
		for {
			msg, err := watcher.Next()
			if err != nil {
				_ = watcher.Close()
				break
			}
			if msg.BrowseToURL != nil && *msg.BrowseToURL != "" {
				n.setAuthURL(*msg.BrowseToURL)
			}
			if msg.State != nil && *msg.State == ipn.Running {
				n.setAuthURL("")
			}
			if msg.State != nil || msg.InitialStatus != nil || msg.SelfChange != nil ||
				len(msg.PeersChanged) > 0 || len(msg.PeersRemoved) > 0 || msg.LoginFinished != nil || msg.BrowseToURL != nil {
				n.refreshSnapshot(ctx)
			}
		}
	}
}

func (n *Node) setAuthURL(u string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.authURL == u {
		return
	}
	n.authURL = u
	close(n.authCh)
	n.authCh = make(chan struct{})
}

func (n *Node) refreshSnapshot(ctx context.Context) {
	st, err := n.lc.Status(ctx)
	if err != nil || st == nil {
		return
	}
	dnsCfg, err := n.lc.DNSConfig(ctx)
	if err != nil {
		dnsCfg = nil
	}
	if st.AuthURL != "" {
		n.setAuthURL(st.AuthURL)
	} else if st.BackendState == ipn.Running.String() {
		n.setAuthURL("")
	}
	n.mu.RLock()
	cachedURL := n.authURL
	n.mu.RUnlock()

	snap := snapshotFromStatus(n.name, st, dnsCfg, cachedURL)
	n.mu.Lock()
	n.lastSnap = snap
	n.mu.Unlock()

	if n.onSnapshot != nil {
		n.onSnapshot(snap)
	}
}

func snapshotFromStatus(name string, st *ipnstate.Status, dnsCfg *tailcfg.DNSConfig, authURL string) router.Snapshot {
	snap := router.Snapshot{
		Name:         name,
		BackendState: st.BackendState,
		AuthURL:      authURL,
	}
	if st.AuthURL != "" {
		snap.AuthURL = st.AuthURL
	}
	if st.CurrentTailnet != nil && st.CurrentTailnet.MagicDNSSuffix != "" {
		snap.MagicDNSSuffix = st.CurrentTailnet.MagicDNSSuffix
	} else if st.MagicDNSSuffix != "" {
		snap.MagicDNSSuffix = st.MagicDNSSuffix
	}
	if dnsCfg != nil {
		for dom := range dnsCfg.Routes {
			snap.SplitDNSDomains = append(snap.SplitDNSDomains, dom)
		}
		snap.SearchDomains = append(snap.SearchDomains, dnsCfg.Domains...)
	}
	if st.Self != nil {
		p := peerFromStatus(st.Self)
		snap.Self = &p
	}
	for _, ps := range st.Peer {
		if ps == nil {
			continue
		}
		p := peerFromStatus(ps)
		snap.Peers = append(snap.Peers, p)
		snap.Subnets = append(snap.Subnets, p.PrimaryRoutes...)
	}
	return snap
}

func peerFromStatus(ps *ipnstate.PeerStatus) router.Peer {
	p := router.Peer{
		HostName: ps.HostName,
		DNSName:  ps.DNSName,
		Online:   ps.Online,
	}
	for _, ip := range ps.TailscaleIPs {
		if ip.Is4() && !p.IPv4.IsValid() {
			p.IPv4 = ip
		} else if ip.Is6() && !p.IPv6.IsValid() {
			p.IPv6 = ip
		}
	}
	if ps.PrimaryRoutes != nil {
		for _, r := range ps.PrimaryRoutes.All() {
			p.PrimaryRoutes = append(p.PrimaryRoutes, r)
		}
	}
	return p
}

func (n *Node) handleInboundTCP(src, dst netip.AddrPort) (func(net.Conn), bool) {
	if n.cfg.ShieldsUp {
		return nil, true
	}
	var targetIP netip.Addr
	if n.cfg.InboundLANTarget != "" {
		parsed, err := netip.ParseAddr(n.cfg.InboundLANTarget)
		if err != nil || !parsed.Is4() {
			return nil, true
		}
		targetIP = parsed
	} else if n.inboundTarget != nil {
		ip, ok := n.inboundTarget()
		if !ok || !ip.Is4() || ip.IsLoopback() {
			return nil, true
		}
		targetIP = ip
	} else {
		return nil, true
	}

	targetAddr := netip.AddrPortFrom(targetIP, dst.Port()).String()
	return func(in net.Conn) {
		defer in.Close()
		out, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
		if err != nil {
			return
		}
		defer out.Close()
		splice(in, out)
	}, true
}

func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copySide(a, b)
	go copySide(b, a)
	wg.Wait()
}

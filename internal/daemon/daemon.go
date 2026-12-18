// Package daemon coordinates tailnet nodes, DNS, gVisor forwarding, and OS TUN lifecycle.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/Mearman/tailnetd/internal/config"
	"github.com/Mearman/tailnetd/internal/ctl"
	"github.com/Mearman/tailnetd/internal/dns"
	"github.com/Mearman/tailnetd/internal/fakeip"
	"github.com/Mearman/tailnetd/internal/router"
	"github.com/Mearman/tailnetd/internal/tailnet"
	"github.com/Mearman/tailnetd/internal/tun"
)

// Daemon runs the full multi-tailnet router, FakeIP tunnel, DNS server, and control socket.
type Daemon struct {
	version    string
	cfg        *config.Config
	fakePrefix netip.Prefix
	pool       *fakeip.Pool
	router     *router.Router
	nodes      map[string]*tailnet.Node
	nodeOrder  []*tailnet.Node
	hostnames  map[string]string
	tunDev     *tun.Device
	eng        *tun.Engine
	dnsSrv     *dns.Server
	routeMgr   *tun.RouteManager
	dnsMgr     tun.SystemDNS
	ctlSrv     *ctl.Server

	reconcileCh chan struct{}
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	logf        func(string, ...any)

	lanMu    sync.RWMutex
	lastLANs []netip.Prefix
}

// Run starts the daemon and blocks until ctx is cancelled, then cleans up routes and resolver files.
func Run(ctx context.Context, cfg *config.Config, version string) error {
	d, err := New(cfg, version, log.Printf)
	if err != nil {
		return err
	}
	if err := d.Start(ctx); err != nil {
		_ = d.Close()
		return err
	}
	<-ctx.Done()
	return d.Close()
}

// New constructs a Daemon without starting OS interfaces or network sockets.
func New(cfg *config.Config, version string, logf func(string, ...any)) (*Daemon, error) {
	if logf == nil {
		logf = log.Printf
	}
	fakePrefix, err := cfg.TUN.FakePrefix()
	if err != nil {
		return nil, err
	}
	pool, err := fakeip.NewPool(fakePrefix, filepath.Join(cfg.StateDir, "fakeip.json"))
	if err != nil {
		return nil, err
	}

	osHost, _ := os.Hostname()
	names := make([]string, len(cfg.Tailnets))
	for i, tn := range cfg.Tailnets {
		names[i] = tn.Name
	}
	r := router.New(names)

	d := &Daemon{
		version:     version,
		cfg:         cfg,
		fakePrefix:  fakePrefix,
		pool:        pool,
		router:      r,
		nodes:       make(map[string]*tailnet.Node, len(cfg.Tailnets)),
		nodeOrder:   make([]*tailnet.Node, 0, len(cfg.Tailnets)),
		hostnames:   make(map[string]string, len(cfg.Tailnets)),
		reconcileCh: make(chan struct{}, 1),
		logf:        logf,
	}

	for _, tn := range cfg.Tailnets {
		host := cfg.EffectiveHostname(tn, osHost)
		n, err := tailnet.New(tailnet.Options{
			Config:   tn,
			Hostname: host,
			StateDir: cfg.StateDir,
			InboundTarget: func() (netip.Addr, bool) {
				_, ip := tun.DetectLocalLAN(d.fakePrefix)
				return ip, ip.IsValid()
			},
			OnSnapshot: func(snap router.Snapshot) {
				d.router.Update(snap)
				d.triggerReconcile()
			},
			Logf: logf,
		})
		if err != nil {
			return nil, fmt.Errorf("init tailnet %s: %w", tn.Name, err)
		}
		d.nodes[strings.ToLower(tn.Name)] = n
		d.nodeOrder = append(d.nodeOrder, n)
		d.hostnames[strings.ToLower(tn.Name)] = host
	}

	dial := func(ctx context.Context, name, network, address string) (net.Conn, error) {
		n, ok := d.nodes[strings.ToLower(name)]
		if !ok {
			return nil, fmt.Errorf("unknown tailnet %q", name)
		}
		return n.Dial(ctx, network, address)
	}
	ping := func(ctx context.Context, name string, dst netip.Addr) (time.Duration, error) {
		n, ok := d.nodes[strings.ToLower(name)]
		if !ok {
			return 0, fmt.Errorf("unknown tailnet %q", name)
		}
		return n.Ping(ctx, dst)
	}
	lanFn := func() []netip.Prefix {
		d.lanMu.RLock()
		defer d.lanMu.RUnlock()
		return d.lastLANs
	}

	eng, err := tun.NewEngine(uint32(cfg.TUN.MTU), pool, r, dial, ping, lanFn, logf)
	if err != nil {
		return nil, err
	}
	d.eng = eng

	dnsAddr := net.JoinHostPort(pool.Peer().String(), "53")
	d.dnsSrv = dns.NewServer(dnsAddr, r, pool, func(name string) (dns.QueryClient, bool) {
		n, ok := d.nodes[strings.ToLower(name)]
		return n, ok
	})
	d.eng.SetDNSHandler(d.dnsSrv.HandleQuery)
	d.ctlSrv = ctl.NewServer(cfg.ControlSocket, cfg.ControlSocketGroup, d)
	return d, nil
}

// Start opens the utun interface, binds the control socket, and brings up all tailnets.
func (d *Daemon) Start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	d.cancel = cancel

	// Clear stale marker-owned resolver files from any previous ungraceful shutdown.
	if err := tun.CleanupStaleDNS(); err != nil {
		return err
	}

	dev, err := tun.OpenDevice(d.cfg.TUN.MTU, d.pool.Gateway(), d.pool.Peer(), d.fakePrefix)
	if err != nil {
		return err
	}
	d.tunDev = dev
	d.routeMgr = tun.NewRouteManager(dev.Name(), tun.NewSystemRouteOps())
	d.dnsMgr = tun.NewSystemDNS(dev.Name())
	lans, _ := tun.DetectLocalLAN(d.fakePrefix)
	d.setLANs(lans)

	if err := d.ctlSrv.Start(); err != nil {
		return err
	}

	d.wg.Add(3)
	go func() {
		defer d.wg.Done()
		d.pumpInbound()
	}()
	go func() {
		defer d.wg.Done()
		d.pumpOutbound(runCtx)
	}()
	go func() {
		defer d.wg.Done()
		d.reconcileLoop(runCtx)
	}()

	for _, n := range d.nodeOrder {
		if err := n.Start(runCtx); err != nil {
			return err
		}
	}
	d.triggerReconcile()
	d.logf("tailnetd started: utun=%s dns=%s fake_range=%s tailnets=%d",
		dev.Name(), d.dnsSrv.BoundAddr(), d.fakePrefix, len(d.nodeOrder))
	return nil
}

// Close tears down sockets, removes resolver files and utun routes, and closes tsnet servers.
func (d *Daemon) Close() error {
	if d.cancel != nil {
		d.cancel()
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var errs []error
	if d.ctlSrv != nil {
		if err := d.ctlSrv.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	if d.dnsSrv != nil {
		if err := d.dnsSrv.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	if d.dnsMgr != nil {
		if err := d.dnsMgr.Cleanup(); err != nil {
			errs = append(errs, err)
		}
		tun.FlushSystemDNS()
	}
	if d.tunDev != nil {
		if err := d.tunDev.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if d.eng != nil {
		d.eng.Close()
	}
	d.wg.Wait()
	for _, n := range d.nodeOrder {
		if err := n.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Status implements ctl.Backend.
func (d *Daemon) Status() ctl.StatusResponse {
	domains, searches := d.router.ManagedDomains()
	var activeRoutes []netip.Prefix
	if d.routeMgr != nil {
		activeRoutes = d.routeMgr.Active()
	}
	tunName := ""
	if d.tunDev != nil {
		tunName = d.tunDev.Name()
	}
	out := ctl.StatusResponse{
		Version:        d.version,
		TUNName:        tunName,
		FakeRange:      d.fakePrefix.String(),
		DNSAddr:        d.dnsSrv.BoundAddr(),
		ActiveRoutes:   activeRoutes,
		ManagedDomains: domains,
		SearchDomains:  searches,
		Tailnets:       make([]ctl.TailnetStatus, 0, len(d.nodeOrder)),
	}
	for i, n := range d.nodeOrder {
		snap := n.Snapshot()
		var selfIPs []netip.Addr
		if snap.Self != nil {
			if snap.Self.IPv4.IsValid() {
				selfIPs = append(selfIPs, snap.Self.IPv4)
			}
			if snap.Self.IPv6.IsValid() {
				selfIPs = append(selfIPs, snap.Self.IPv6)
			}
		}
		online := 0
		for _, p := range snap.Peers {
			if p.Online {
				online++
			}
		}
		out.Tailnets = append(out.Tailnets, ctl.TailnetStatus{
			Name:           snap.Name,
			Hostname:       d.hostnames[strings.ToLower(snap.Name)],
			BackendState:   snap.BackendState,
			MagicDNSSuffix: snap.MagicDNSSuffix,
			SelfIPs:        selfIPs,
			PeerCount:      len(snap.Peers),
			OnlinePeers:    online,
			Subnets:        snap.Subnets,
			ShieldsUp:      d.cfg.Tailnets[i].ShieldsUp,
			AuthURL:        snap.AuthURL,
		})
	}
	return out
}

// StartLogin implements ctl.Backend.
func (d *Daemon) StartLogin(ctx context.Context, tailnetName string) (ctl.LoginResponse, int) {
	n, ok := d.nodes[strings.ToLower(tailnetName)]
	if !ok {
		return ctl.LoginResponse{
			Tailnet: tailnetName,
			Error:   fmt.Sprintf("unknown tailnet %q", tailnetName),
		}, http.StatusNotFound
	}
	url, state, err := n.StartLogin(ctx)
	resp := ctl.LoginResponse{
		Tailnet: n.Name(),
		State:   state,
		AuthURL: url,
	}
	if err != nil {
		resp.Error = err.Error()
		return resp, http.StatusGatewayTimeout
	}
	return resp, http.StatusOK
}

// ResolveDebug implements ctl.Backend.
func (d *Daemon) ResolveDebug(ctx context.Context, host string) ctl.ResolveResponse {
	res := d.router.Resolve(host)
	out := ctl.ResolveResponse{
		Query:         host,
		Tailnet:       res.Tailnet,
		CanonicalHost: res.CanonicalHost,
		RealIP:        res.RealIP,
	}
	switch res.Outcome {
	case router.OutcomeFound:
		out.Outcome = "found"
		if fakeIP, err := d.pool.Assign(fakeip.Target{
			Tailnet: res.Tailnet,
			Host:    res.CanonicalHost,
			RealIP:  res.RealIP,
		}); err == nil {
			out.FakeIP = fakeIP
		}
	case router.OutcomeSplitDNS:
		out.Outcome = "split_dns"
		req := new(mdns.Msg)
		req.SetQuestion(mdns.Fqdn(host), mdns.TypeA)
		msg := d.dnsSrv.HandleQuery(ctx, req)
		if msg != nil {
			for _, rr := range msg.Answer {
				if a, ok := rr.(*mdns.A); ok {
					if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
						out.FakeIP = ip
						if t, found := d.pool.Lookup(ip); found {
							out.RealIP = t.RealIP
						}
						break
					}
				}
			}
		}
	case router.OutcomeTemporaryError:
		out.Outcome = "temporary_error"
	case router.OutcomeNoData:
		out.Outcome = "no_ipv4"
	default:
		out.Outcome = "nxdomain"
	}
	return out
}

func (d *Daemon) triggerReconcile() {
	select {
	case d.reconcileCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) setLANs(lans []netip.Prefix) {
	d.lanMu.Lock()
	d.lastLANs = lans
	d.lanMu.Unlock()
}

func (d *Daemon) reconcileLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	lastTick := time.Now()
	var wakeFlushPending bool

	apply := func(flush bool) {
		lans, _ := tun.DetectLocalLAN(d.fakePrefix)
		prevLANs := func() []netip.Prefix {
			d.lanMu.RLock()
			defer d.lanMu.RUnlock()
			return d.lastLANs
		}()
		lanChanged := !reflect.DeepEqual(lans, prevLANs)
		d.setLANs(lans)

		domains, searches := d.router.ManagedDomains()
		changed, err := d.dnsMgr.Sync(d.pool.Peer(), domains, searches)
		if err != nil {
			d.logf("sync resolver: %v", err)
		}

		// The fake range is installed once, when the device opens, so a table rebuilt later (the kernel failing
		// to read it under memory pressure, another program deleting it) would leave every tailnet name
		// resolving to an address nothing routes.
		if err := d.routeMgr.Ensure(d.fakePrefix); err != nil {
			d.logf("ensure fake range route: %v", err)
		}

		desired := d.router.DesiredSubnets(d.fakePrefix, lans)
		if err := d.routeMgr.Reconcile(desired); err != nil {
			d.logf("reconcile routes: %v", err)
		}

		if flush || changed || lanChanged || !d.dnsMgr.Intact(d.pool.Peer(), domains, searches) {
			tun.FlushSystemDNS()
		}
	}

	apply(false)

	for {
		select {
		case <-ctx.Done():
			return
		case <-d.reconcileCh:
			apply(wakeFlushPending)
			wakeFlushPending = false
		case now := <-ticker.C:
			// Compare wall-clock advancement against elapsed tick interval to detect macOS sleep/wake.
			wallDelta := now.Round(0).Sub(lastTick.Round(0))
			lastTick = now
			slept := wallDelta > 30*time.Second
			if slept {
				wakeFlushPending = true
			}
			apply(slept)
		}
	}
}

func (d *Daemon) pumpInbound() {
	scratch, sizes := d.tunDev.NewPacketScratch()
	for {
		pkts, err := d.tunDev.ReadPackets(scratch, sizes)
		if err != nil {
			return
		}
		for _, pkt := range pkts {
			if len(pkt) > 0 {
				d.eng.InjectInbound(pkt)
			}
		}
	}
}

func (d *Daemon) pumpOutbound(ctx context.Context) {
	for {
		pkt, ok := d.eng.ReadOutbound(ctx)
		if !ok {
			return
		}
		if err := d.tunDev.WritePacket(pkt); err != nil {
			return
		}
	}
}

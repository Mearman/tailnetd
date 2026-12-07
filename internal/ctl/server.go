// Package ctl serves Unix domain socket control endpoints for tailnetd CLI commands, reachable by root and an optional configured group.
package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

// TailnetStatus describes one tailnet node for `tailnetd status`.
type TailnetStatus struct {
	Name           string         `json:"name"`
	Hostname       string         `json:"hostname"`
	BackendState   string         `json:"backend_state"`
	MagicDNSSuffix string         `json:"magic_dns_suffix,omitempty"`
	SelfIPs        []netip.Addr   `json:"self_ips,omitempty"`
	PeerCount      int            `json:"peer_count"`
	OnlinePeers    int            `json:"online_peers"`
	Subnets        []netip.Prefix `json:"subnets,omitempty"`
	ShieldsUp      bool           `json:"shields_up"`
	AuthURL        string         `json:"auth_url,omitempty"`
}

// StatusResponse is returned by GET /status.
type StatusResponse struct {
	Version        string          `json:"version"`
	TUNName        string          `json:"tun_name,omitempty"`
	FakeRange      string          `json:"fake_range"`
	DNSAddr        string          `json:"dns_addr"`
	ActiveRoutes   []netip.Prefix  `json:"active_routes,omitempty"`
	ManagedDomains []string        `json:"managed_domains,omitempty"`
	SearchDomains  []string        `json:"search_domains,omitempty"`
	Tailnets       []TailnetStatus `json:"tailnets"`
}

// LoginResponse is returned by POST /login.
type LoginResponse struct {
	Tailnet string `json:"tailnet"`
	State   string `json:"state"`
	AuthURL string `json:"auth_url,omitempty"`
	Error   string `json:"error,omitempty"`
}

// ResolveResponse is returned by GET /resolve.
type ResolveResponse struct {
	Query         string     `json:"query"`
	Outcome       string     `json:"outcome"`
	Tailnet       string     `json:"tailnet,omitempty"`
	CanonicalHost string     `json:"canonical_host,omitempty"`
	RealIP        netip.Addr `json:"real_ip,omitempty"`
	FakeIP        netip.Addr `json:"fake_ip,omitempty"`
	Error         string     `json:"error,omitempty"`
}

// Backend supplies live daemon state and actions to the control server.
type Backend interface {
	Status() StatusResponse
	StartLogin(ctx context.Context, tailnet string) (LoginResponse, int)
	ResolveDebug(ctx context.Context, host string) ResolveResponse
}

// Server exposes the HTTP-over-Unix-socket control API.
type Server struct {
	sockPath string
	group    string
	backend  Backend
	ln       net.Listener
	httpSrv  *http.Server
}

// NewServer constructs a control socket server at sockPath. A non-empty group names the
// operating-system group that is granted read and write access to the socket; an empty
// group leaves the socket accessible to its owner (root when run as a daemon) only.
func NewServer(sockPath, group string, backend Backend) *Server {
	s := &Server{
		sockPath: sockPath,
		group:    group,
		backend:  backend,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", s.handleStatus)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("GET /resolve", s.handleResolve)
	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return s
}

// Start removes any stale socket, binds sockPath, and serves HTTP requests. The socket has
// mode 0600, or mode 0660 owned by the configured group so that group members can query and
// control the daemon without root.
func (s *Server) Start() error {
	if err := os.MkdirAll(filepath.Dir(s.sockPath), 0o755); err != nil {
		return fmt.Errorf("mkdir socket dir: %w", err)
	}
	_ = os.Remove(s.sockPath)
	ln, err := net.Listen("unix", s.sockPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", s.sockPath, err)
	}
	mode := os.FileMode(0o600)
	if s.group != "" {
		g, err := user.LookupGroup(s.group)
		if err != nil {
			_ = ln.Close()
			_ = os.Remove(s.sockPath)
			return fmt.Errorf("control socket group: %w", err)
		}
		gid, err := strconv.Atoi(g.Gid)
		if err != nil {
			_ = ln.Close()
			_ = os.Remove(s.sockPath)
			return fmt.Errorf("control socket group %q has non-numeric gid %q: %w", s.group, g.Gid, err)
		}
		if err := os.Chown(s.sockPath, -1, gid); err != nil {
			_ = ln.Close()
			_ = os.Remove(s.sockPath)
			return fmt.Errorf("chown %s to group %s: %w", s.sockPath, s.group, err)
		}
		mode = 0o660
	}
	if err := os.Chmod(s.sockPath, mode); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.sockPath)
		return fmt.Errorf("chmod %s: %w", s.sockPath, err)
	}
	s.ln = ln
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	return nil
}

// Shutdown closes the Unix socket listener and removes sockPath.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpSrv.Shutdown(ctx)
	_ = os.Remove(s.sockPath)
	return err
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.backend.Status())
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("tailnet")
	if name == "" {
		writeJSON(w, http.StatusBadRequest, LoginResponse{Error: "missing tailnet query parameter"})
		return
	}
	resp, code := s.backend.StartLogin(r.Context(), name)
	writeJSON(w, code, resp)
}

func (s *Server) handleResolve(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" {
		writeJSON(w, http.StatusBadRequest, ResolveResponse{Error: "missing host query parameter"})
		return
	}
	writeJSON(w, http.StatusOK, s.backend.ResolveDebug(r.Context(), host))
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// NewClient returns an HTTP client configured to dial sockPath.
func NewClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

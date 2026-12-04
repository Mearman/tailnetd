package ctl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

type stubBackend struct{}

func (stubBackend) Status() StatusResponse {
	return StatusResponse{Version: "test", FakeRange: "198.18.0.0/15", DNSAddr: "198.18.0.1:53"}
}

func (stubBackend) StartLogin(_ context.Context, tailnet string) (LoginResponse, int) {
	if tailnet == "missing" {
		return LoginResponse{Tailnet: tailnet, Error: "unknown tailnet"}, http.StatusNotFound
	}
	return LoginResponse{Tailnet: tailnet, State: "NeedsLogin", AuthURL: "https://login.tailscale.com/a/example"}, http.StatusOK
}

func (stubBackend) ResolveDebug(_ context.Context, host string) ResolveResponse {
	return ResolveResponse{
		Query:   host,
		Outcome: "found",
		Tailnet: "alpha",
		RealIP:  netip.MustParseAddr("100.64.0.10"),
		FakeIP:  netip.MustParseAddr("198.18.0.10"),
	}
}

func TestUnixSocketEndpointsAndPermissions(t *testing.T) {
	// macOS restricts Unix domain socket paths to 104 bytes, which t.TempDir() can exceed with long test names.
	dir, err := os.MkdirTemp("", "tnctl-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	srv := NewServer(sock, stubBackend{})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	info, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("socket mode = %o, want 0600", mode)
	}

	client := NewClient(sock)
	resp, err := client.Get("http://unix/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.Version != "test" {
		t.Fatalf("StatusResponse.Version = %q, want test", st.Version)
	}

	lresp, err := client.Post("http://unix/login?tailnet=alpha", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lresp.Body.Close()
	var lr LoginResponse
	if err := json.NewDecoder(lresp.Body).Decode(&lr); err != nil {
		t.Fatal(err)
	}
	if lr.AuthURL == "" {
		t.Fatalf("expected AuthURL in LoginResponse")
	}

	rresp, err := client.Get("http://unix/resolve?host=db.alpha")
	if err != nil {
		t.Fatal(err)
	}
	defer rresp.Body.Close()
	var rr ResolveResponse
	if err := json.NewDecoder(rresp.Body).Decode(&rr); err != nil {
		t.Fatal(err)
	}
	if rr.Outcome != "found" || rr.FakeIP.String() != "198.18.0.10" {
		t.Fatalf("ResolveResponse = %+v", rr)
	}
}

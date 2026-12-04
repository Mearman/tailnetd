// Command tailnetd runs the multi-tailnet FakeIP daemon and CLI control commands.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Mearman/tailnetd/internal/config"
	"github.com/Mearman/tailnetd/internal/ctl"
	"github.com/Mearman/tailnetd/internal/daemon"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "login":
		return cmdLogin(args[1:])
	case "resolve":
		return cmdResolve(args[1:])
	case "version":
		fmt.Println(version)
		return 0
	case "-h", "--help", "help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `tailnetd runs multiple Tailscale tailnets simultaneously via a FakeIP macOS TUN.

Usage:
  tailnetd run [-config /usr/local/etc/tailnetd/config.json]
  tailnetd status [-socket /var/run/tailnetd.sock] [-json]
  tailnetd login [-socket /var/run/tailnetd.sock] <tailnet>
  tailnetd resolve [-socket /var/run/tailnetd.sock] <hostname>
  tailnetd version`)
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", "/usr/local/etc/tailnetd/config.json", "path to JSON config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := daemon.Run(ctx, cfg, version); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	sock := fs.String("socket", config.DefaultControlSocket, "control socket path")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	resp, err := ctl.NewClient(*sock).Get("http://unix/status")
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect %s: %v\n", *sock, err)
		return 1
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "%s\n", strings.TrimSpace(string(body)))
		return 1
	}
	if *asJSON {
		fmt.Println(strings.TrimSpace(string(body)))
		return 0
	}
	var st ctl.StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("tailnetd %s (tun=%s, fake_range=%s, dns=%s)\n", st.Version, st.TUNName, st.FakeRange, st.DNSAddr)
	if len(st.SearchDomains) > 0 {
		fmt.Printf("search: %s\n", strings.Join(st.SearchDomains, ", "))
	}
	if len(st.ActiveRoutes) > 0 {
		strs := make([]string, len(st.ActiveRoutes))
		for i, p := range st.ActiveRoutes {
			strs[i] = p.String()
		}
		fmt.Printf("subnets: %s\n", strings.Join(strs, ", "))
	}
	for _, tn := range st.Tailnets {
		var ips []string
		for _, ip := range tn.SelfIPs {
			ips = append(ips, ip.String())
		}
		line := fmt.Sprintf("  %-12s %-12s host=%s peers=%d/%d shields_up=%t",
			tn.Name, tn.BackendState, tn.Hostname, tn.OnlinePeers, tn.PeerCount, tn.ShieldsUp)
		if tn.MagicDNSSuffix != "" {
			line += " suffix=" + tn.MagicDNSSuffix
		}
		if len(ips) > 0 {
			line += " ips=" + strings.Join(ips, ",")
		}
		if tn.AuthURL != "" {
			line += " auth_url=" + tn.AuthURL
		}
		fmt.Println(line)
	}
	return 0
}

func cmdLogin(args []string) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	sock := fs.String("socket", config.DefaultControlSocket, "control socket path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: tailnetd login [-socket PATH] <tailnet>")
		return 2
	}
	name := fs.Arg(0)
	resp, err := ctl.NewClient(*sock).Post("http://unix/login?tailnet="+url.QueryEscape(name), "", nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect %s: %v\n", *sock, err)
		return 1
	}
	defer resp.Body.Close()
	var lr ctl.LoginResponse
	if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if lr.Error != "" {
		fmt.Fprintln(os.Stderr, lr.Error)
		return 1
	}
	if lr.AuthURL != "" {
		fmt.Println(lr.AuthURL)
		return 0
	}
	fmt.Printf("%s: %s\n", lr.Tailnet, lr.State)
	return 0
}

func cmdResolve(args []string) int {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	sock := fs.String("socket", config.DefaultControlSocket, "control socket path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: tailnetd resolve [-socket PATH] <hostname>")
		return 2
	}
	host := fs.Arg(0)
	resp, err := ctl.NewClient(*sock).Get("http://unix/resolve?host=" + url.QueryEscape(host))
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect %s: %v\n", *sock, err)
		return 1
	}
	defer resp.Body.Close()
	var rr ctl.ResolveResponse
	if err := json.NewDecoder(resp.Body).Decode(&rr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if rr.Error != "" {
		fmt.Fprintln(os.Stderr, rr.Error)
		return 1
	}
	fmt.Printf("%s -> %s", rr.Query, rr.Outcome)
	if rr.Tailnet != "" {
		fmt.Printf(" tailnet=%s", rr.Tailnet)
	}
	if rr.RealIP.IsValid() {
		fmt.Printf(" real=%s", rr.RealIP)
	}
	if rr.FakeIP.IsValid() {
		fmt.Printf(" fake=%s", rr.FakeIP)
	}
	fmt.Println()
	return 0
}

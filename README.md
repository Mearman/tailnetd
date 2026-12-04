# tailnetd

> macOS daemon joining multiple Tailscale tailnets simultaneously via FakeIP routing and embedded `tsnet`.
> Go · Tailscale `tsnet` · gVisor · macOS `utun`

`tailnetd` connects a Mac to two or more Tailscale or Headscale tailnets at the same time while leaving the standalone `Tailscale.app` free for interactive switching. Each tailnet runs as an embedded `tsnet.Server`, and outbound connections are routed through a FakeIP-only `utun` interface (`198.18.0.0/15` by default) with per-domain `/etc/resolver/` files managed safely via marker comments. It never adds routes inside `100.64.0.0/10` and never registers `100.100.100.100`.

## Behaviour

- **DNS and MagicDNS**: assigns stable IPv4 FakeIPs per `(tailnet, hostname, real IP)` tuple so colliding `100.64.0.0/10` addresses never conflict, returns real `NXDOMAIN` on misses so bare-hostname search domains fall through cleanly across tailnets, omits tailnet ULA `AAAA` records on the IPv4 FakeIP tunnel, and forwards configured split-DNS domains while keeping non-tailnet public answers direct.
- **TCP, UDP, and ICMP**: forwards TCP and UDP flows through a userspace gVisor stack to the owning `tsnet` dialer, drops unclaimed FakeIPs with TCP resets to avoid routing loops, answers ICMPv4 echo requests only after `LocalClient.Ping` succeeds, and reconciles non-overlapping advertised IPv4 subnets while skipping local LAN CIDRs.
- **Inbound connections**: when `shields_up` is `false`, forwards incoming tailnet TCP connections (already filtered by tailnet ACLs inside `tsnet`) to the host's primary non-loopback LAN IPv4 address so services bound to `0.0.0.0` are reachable while loopback-only listeners stay private.
- **macOS resolver safety**: writes `/etc/resolver/<domain>` and `/etc/resolver/search.tailnetd` prefixed with `# managed by tailnetd; removed on exit`, refuses to alter unmanaged files, flushes the macOS DNS cache on topology or wake changes, and removes all managed files cleanly on shutdown.

## Configuration

```json
{
  "hostname": "workstation",
  "state_dir": "/var/lib/tailnetd",
  "control_socket": "/var/run/tailnetd.sock",
  "tun": {
    "fake_range": "198.18.0.0/15",
    "mtu": 1500
  },
  "tailnets": [
    {
      "name": "personal",
      "shields_up": false
    },
    {
      "name": "work",
      "auth_key_file": "/usr/local/etc/tailnetd/work.key",
      "shields_up": false
    }
  ]
}
```

## Usage

```sh
sudo tailnetd run -config /usr/local/etc/tailnetd/config.json
sudo tailnetd status
sudo tailnetd login personal
sudo tailnetd resolve db.personal
```

## Licence

[BSD 3-Clause](LICENSE)

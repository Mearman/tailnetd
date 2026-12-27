# tailnetd

> macOS and Linux daemon joining multiple Tailscale tailnets simultaneously via FakeIP routing and embedded `tsnet`.
> Go · Tailscale `tsnet` · gVisor · macOS `utun` · Linux `tun` & `systemd-resolved`

`tailnetd` connects a macOS or Linux host to two or more Tailscale or Headscale tailnets at the same time while leaving any standalone `Tailscale.app` or `tailscaled` instance free for interactive switching. Each tailnet runs as an embedded `tsnet.Server`, and outbound connections are routed through a FakeIP-only tunnel interface (`198.18.0.0/15` by default) with per-domain macOS `/etc/resolver/` files or Linux `systemd-resolved` (`resolvectl`) link rules. It never adds routes inside `100.64.0.0/10` and never registers `100.100.100.100`.

## Behaviour

- **DNS and MagicDNS**: assigns stable IPv4 FakeIPs per `(tailnet, hostname, real IP)` tuple so colliding `100.64.0.0/10` addresses never conflict, returns real `NXDOMAIN` on misses so bare-hostname search domains fall through cleanly across tailnets, omits tailnet ULA `AAAA` records on the IPv4 FakeIP tunnel, and forwards configured split-DNS domains while keeping non-tailnet public answers direct.
- **TCP, UDP, and ICMP**: forwards TCP and UDP flows through a userspace gVisor stack to the owning `tsnet` dialer, drops unclaimed FakeIPs with TCP resets to avoid routing loops, answers ICMPv4 echo requests only after `LocalClient.Ping` succeeds, and reconciles non-overlapping advertised IPv4 subnets while skipping local LAN CIDRs.
- **Inbound connections**: when `shields_up` is `false`, forwards incoming tailnet TCP connections (already filtered by tailnet ACLs inside `tsnet`) to the host's primary non-loopback LAN IPv4 address so services bound to `0.0.0.0` are reachable while loopback-only listeners stay private.
- **OS DNS integration**: on macOS, writes `/etc/resolver/<domain>` and `/etc/resolver/search.tailnetd` prefixed with `# managed by tailnetd; removed on exit` while leaving unmanaged files alone; on Linux, configures per-link DNS and domain routing on `tailnetd0` via `systemd-resolved` (`resolvectl`) with `default-route false`; flushes system DNS caches on topology or wake changes and cleans up on shutdown.

## Configuration

```json
{
  "hostname": "workstation",
  "state_dir": "/var/lib/tailnetd",
  "control_socket": "/var/run/tailnetd.sock",
  "control_socket_group": "admin",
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

`control_socket_group` is optional. When omitted, the control socket is mode 0600 and only root can run `tailnetd status`, `login` and `resolve`. When set to an operating-system group name, the socket is owned by that group with mode 0660, so its members can use the CLI without root; the daemon refuses to start if the group does not exist. Membership of the group grants every control endpoint, including `login`, so name a group whose members you already trust with the daemon.

## Usage

```sh
sudo tailnetd run -config /usr/local/etc/tailnetd/config.json
sudo tailnetd status
sudo tailnetd login personal
sudo tailnetd resolve db.personal
```

## Releases

Every push to `main` that contains a `fix`, `feat` or breaking conventional commit since the last tag is released by CI: [svu](https://github.com/caarlos0/svu) works out the version and [GoReleaser](https://goreleaser.com) builds and publishes it. Other commit types do not release on their own, and tags are never pushed by hand.

## Licence

[BSD 3-Clause](LICENSE)

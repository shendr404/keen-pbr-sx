---
title: Xray core selection
weight: 20
---

Design for a second proxy core. sing-box stays the default. Xray is optional and is not shipped inside keen-pbr-sx.

Checked against Xray-core `v26.10.29` (the Entware `xray-core` build of 26 November 2026 for `mipsel-3.4` and `aarch64-3.10`) and the TUN inbound described in `proxy/tun/README.md` on `XTLS/Xray-core` main.

## How sing-box is wired today

Each saved node becomes one TUN and one keen-pbr-sx `interface` outbound. The Outbounds page owns groups. A `urltest` or `icmptest` group is a keen-pbr-sx outbound whose members are those interface tags. keen-pbr-sx does not put a new node into a group by itself.

The link is parsed into a sing-box 1.14 outbound and stored, together with the original link, in `/opt/etc/keen-pbr-sx/sing-box-links.json`. The parser accepts VLESS, VMess, Trojan, Shadowsocks and Hysteria2, and the transports `tcp`, `ws`, `grpc`, `http`, `httpupgrade` and `quic`. `xhttp` and `splithttp` are skipped. VLESS Encryption other than empty or `none` (including `mlkem768x25519plus`) is rejected and never becomes an outbound. A node that later disappears from a subscription stays, marked missing. A node the core cannot carry is kept and marked unsupported, with the reason shown on the row.

`SingboxLinkService::persist` merges managed objects into `/opt/etc/sing-box/config.json` and leaves the rest of the file alone. Managed tags use the `kpbr-` prefix:

- inbound `kpbr-tun-<id>`, type `tun`, `interface_name` `sbtun`, `sbtun2`, …, address `172.19.x.1/30`, MTU 1400, stack `gvisor` or `system`, `auto_route` and `strict_route` off;
- outbound `kpbr-n-<id>` copied from the parsed link;
- one route rule from that inbound to that outbound;
- `kpbr-direct` only when the file had no outbounds of its own.

`sing-box check -c` runs before the new file is kept. A failure restores `config.json.bak-keenpbr`. The first touch of a pre-existing file also keeps `config.json.bak-keenpbr-original`. Reload calls `/opt/etc/init.d/S99sing-box restart`, then `S98sing-box`. If neither script exists, the UI says the config is valid and must be restarted by hand. If the keen-pbr-sx side of the save fails, the link store, the sing-box file and `config.json` are restored together.

keen-pbr-sx then creates an `interface` outbound with the same tag and the TUN name, and no gateway. Policy routing sends the marked flow into that device. `urltest` does not talk to sing-box: it sends an HTTP probe with the outbound fwmark, and the kernel delivers it to the TUN. `icmptest` is the same with ICMP.

## What maps to Xray

Use one Xray process with one TUN inbound per node and routing rules `inboundTag` → `outboundTag`. Xray does not reuse the sing-box names. Its devices are `xrtun`, then `xrtun2`, `xrtun3`, and so on (there is no `xrtun1`, matching `sbtun` / `sbtun2`). The keen-pbr-sx outbound tag stays the node tag. Only the `interface` field changes. A urltest or icmptest member that names the tag is left as it is, so the group still points at the same outbound. A member that stored the old TUN name is rewritten to the new one in that same config save.

Xray TUN inbound landed in `v26.1.23` (23 January 2026, PR 5464) for Linux, Windows, Android and macOS. That first cut used gVisor. `v26.10.17` (12 October 2026) removed gVisor and replaced it with Xray's own TCP/IP stack; the project describes that as a smaller binary and about twice the throughput. Entware currently ships `xray-core` `26.10.29-1` for both `mipsel-3.4` and `aarch64-3.10`, so the build we would depend on is already past the gVisor cut. The installed size of that package is about 28 MiB on aarch64 and about 33 MiB on mipsel. That is disk as well as the RAM the process will touch.

Linux TUN behaviour that the generator must follow:

- `protocol` is `tun`. `settings.name` is the interface (`xrtun`, `xrtun2`, …). `settings.mtu` is the node MTU.
- Without `settings.gateway`, Linux brings the device up and assigns no address. Set `gateway` to the same `172.19.x.1/30` sing-box writes into `address`, so the device is usable as a route target.
- `autoSystemRoutingTable` stays false. keen-pbr-sx owns the policy rules. Xray's own table would fight those rules and can loop.
- `autoSystemDnsToGateway` stays false. It needs systemd-resolved and refuses to start on OpenWrt-style dnsmasq. Keenetic is in that class.
- Xray dials its upstream from the router. Those sockets must follow the main table out of the WAN, not back into `xrtun`. The same constraint already exists for sing-box (`auto_detect_interface`, `auto_route` off).

`urltest` keeps working: the probe is an fwmark on a TCP connection, and any process that reads the TUN and proxies it will carry the probe. `icmptest` does not. Xray's TUN stack answers ICMP echo locally and does not check that the remote host answers. An `icmptest` group member whose device is an Xray TUN would look healthy without measuring the proxy. The UI should say that when the core is Xray.

Do not use socks or dokodemo plus tun2socks for the MVP. That adds a second moving part, a userspace TCP/IP stack outside Xray, and a different failure mode, while Xray 26.10 already has a router-oriented TUN. tun2socks remains a fallback only if a device cannot create `/dev/net/tun` or the 26.10 inbound misbehaves on mipsel. That is a later experiment, not the design.

### Protocols

| Node | sing-box 1.14 in this tree | Xray 26.10.29 |
| --- | --- | --- |
| VLESS TCP | yes | yes |
| VLESS Reality | yes | yes |
| VLESS Encryption (`mlkem768x25519plus` and any value other than empty/`none`) | rejected | yes; this is a reason to offer Xray |
| Reality X25519MLKEM768 key share | not generated | yes in current Xray |
| `xhttp`, `splithttp` | skipped | yes (`xhttp`) |
| `ws`, `grpc`, `http`, `httpupgrade`, `quic` | yes | yes |
| VMess, Trojan, Shadowsocks | yes | yes |
| Hysteria2 | yes | yes since `v26.3.27` (outbound in 26.1.23, inbound and transport completed in 26.3.27). Hysteria 1 is rejected by Xray (`version` must be 2) |

The UI already disables a subscription row and shows `unsupported_reason`. The same row is used per core: a node the selected core cannot render is disabled in the picker, and an interface that already exists is kept and marked unsupported instead of deleted. Copy stays explicit: "not supported by sing-box" or "not supported by Xray", not a generic failure.

## Config and switching

One setting for the whole router, not per node:

```json
{
  "proxy": {
    "core": "sing-box",
    "xray_bin": ""
  }
}
```

`core` is `sing-box` (default) or `xray`. An empty `xray_bin` is searched as `/opt/bin/xray`, `/opt/usr/bin/xray`, then `PATH`. A set path is used as given.

Generated Xray config: `/opt/etc/keen-pbr-sx/xray.json`. It is ours. `/opt/etc/xray/config.json` belongs to the Entware package and is not overwritten. Before keen-pbr-sx starts its own Xray it stops the Entware init if `S24xray`, `S22xray` or `S99xray` is present, so two processes do not both open a TUN. That stop does not disable the script on flash. keen-pbr-sx starts `xray run -format json -c /opt/etc/keen-pbr-sx/xray.json` itself, detached with `start-stop-daemon -b` and a pid file `/tmp/keen-pbr-sx-xray.pid`. Same rule as the package restart: no `setsid` and no `nohup`. Xray writes warnings and errors to `/tmp/keen-pbr-sx-xray.log` (`log.error` in `xray.json`, loglevel `warning`); the file is emptied on each start.

Switch, in order. The two device names can exist at once, so the new process is started before the old one is stopped:

1. Refuse if `core` is `xray` and `xray version` is missing or older than `26.10.17`. The refusal is a clear error. The running core is not touched.
2. Re-parse each stored `link` into that core's outbound. Subscription nodes saved before links were stored have only the sing-box outbound; for Xray a sing-box `vless` outbound is converted (server, uuid, flow, TLS or Reality with uTLS fingerprint, ws/grpc/httpupgrade, and `http` as XHTTP `stream-one`). Anything else, such as `hysteria2`, is unsupported with the protocol in the reason. A node this core cannot render is marked unsupported and keeps its previous interface name. Supported nodes receive the next free `xrtun` or `sbtun` name. New subscriptions keep the original link of each node.
3. Refuse, before touching anything, if the Xray config would have no TUN inbound, if a carried node has no outbound, or if an enabled route rule or a DNS server `detour` would be left on an interface that stops with sing-box (an unsupported node, or a TUN from the user's own sing-box config such as `sbtun`). A urltest/icmptest group counts as lost only when all of its members are. The error names the rule or DNS server; point it at an `xrtun` outbound or `wan` first.
4. Write a candidate file (`xray.candidate.json` for Xray, so the name ends in `.json`). `xray run -test -format json -c` or `sing-box check -c` must pass, or nothing else changes. The candidate is removed either way.
5. Write the live core file and start the selected process while the previous one is still running. For Xray, wait up to 20 s until every expected `xrtun` exists and is up. On timeout stop Xray and restore the file; sing-box was never stopped.
6. In one keen-pbr-sx config save, recreate every managed `interface` outbound (same tag, new interface), rewrite group members that named the old TUN, and store `proxy.core` / `proxy.xray_bin`.
7. Stop the previous core. Rewrite the link store only after that stop succeeds.
8. If start, the keen-pbr-sx save, or the stop fails: stop the process just started, restore the core file, put the previous interface outbounds and `proxy` back, and start the previous core again. The link store stays on the previous core.

A failed test never stops the live process.

The TUN inbound carries `name`, `mtu` and `gateway`, and `gateway` is a list (`["172.19.1.1/30"]`). `autoSystemRoutingTable` and `autoSystemDnsToGateway` are not written: in Xray the first one is a list of routes, not a switch, and keen-pbr-sx does the routing. WebSocket takes its `Host` in `wsSettings.host`; `headers.Host` is deprecated. The field names and types are checked against Xray's `infra/conf` sources, and CI runs `xray run -test -format json` from an official release on configs generated from every supported transport (`tests/test_xray_real.cpp`, set `KEEN_PBR_XRAY_BIN` to run it locally).

## Startup, reload and reboot

With `proxy.core` set to `xray`, the service owns the Xray process:

- **Service start** (also after a reboot, via `S80keen-pbr-sx`). Before the routing is applied, the service regenerates `/opt/etc/keen-pbr-sx/xray.json` from the link store, runs `xray run -test`, starts Xray with the pid file `/tmp/keen-pbr-sx-xray.pid`, and waits up to 20 s for every `xrtun` interface to come up. Only then are the routing rules applied. sing-box is not started. The package `S99sing-box` init runs after ours and may start sing-box anyway; the service stops it once Xray is up and checks again every 30 s for the first ten minutes.
- **Reload** (`S80keen-pbr-sx reload`, SIGHUP, config apply). The same check runs after the apply. If Xray is alive, `xray.json` is unchanged and the interfaces are up, nothing is restarted. A dead Xray, or one whose config changed, is started again.
- **Init script.** `S80keen-pbr-sx stop` and `kill` stop Xray after the service; `restart` stops it first and the new service starts it again. The script reads the pid file and kills the process only if `/proc/<pid>/comm` is `xray`. `start` leaves a running Xray alone.
- **`proxy.core` is `sing-box`.** Nothing changes: the service does not touch Xray.

**If Xray does not start, there is no fallback to sing-box.** The service logs the reason, keeps sing-box off and records the error. The error is shown by `keen-pbr-sx core status` (State: ERROR), by `keen-pbr-sx status` and in the web UI as a problem. The causes are in `/tmp/keen-pbr-sx-xray.log` (the file is recreated on each Xray start) and in syslog. A silent swap would need the keen-pbr-sx outbounds retargeted between `xrtun` and `sbtun` interfaces, which is not safe to do unattended at boot. Fix the cause and run `keen-pbr-sx core xray` (or restart the service), or go back with `keen-pbr-sx core sing-box`.

Edit `proxy.core` through the web UI or `keen-pbr-sx core`. Changing it by hand in `config.json` does not retarget the interface outbounds.

## Staying up under load

These measures come from two outages on 28 November 2026 (18:43 and 23:13). Both followed one pattern. A Discord stream loaded Xray, the `xr_auto` probe (3 tries of 5 s) failed needlessly, and the daemon switched members and flushed every conntrack entry of the group. All clients reconnected at once, each as a new VLESS+Reality connection without mux. Xray kept the old connections for `connIdle` 300 s and grew to 2365–2489 file descriptors and 130–138 MB (much of it in zram swap). The 254 MB router ran out of memory, the daemon hung in D state, and the probe failed with `Resolving timed out` for `www.gstatic.com` because its DNS rode the broken path.

### Xray policy

`xray.json` now carries a level 0 `policy` block: `handshake` 8 s, `connIdle` 120 s (Xray's default is 300), `uplinkOnly` 2 s, `downlinkOnly` 2 s. Statistics (`statsUserUplink`, `statsUserDownlink`, `system.stats*`) are off: they cost memory and CPU and keen-pbr-sx never reads them. The values come from `proxy.xray_handshake_s`, `proxy.xray_conn_idle_s`, `proxy.xray_uplink_only_s` and `proxy.xray_downlink_only_s`. Out-of-range values are clamped (see `docs/openapi.yaml`). A policy change changes `xray.json`, so the next apply (SIGHUP) restarts Xray with the new file after `xray run -test`. The block is checked by the real `xray run -test` in `tests/test_xray_real.cpp` at the defaults, at custom values and at the edges.

### Failover hysteresis

A `urltest` or `icmptest` group declares a member down only after `proxy.failover_failures` failed probes in a row. The default is 2 with `core=xray` and 1 with `core=sing-box`, so sing-box behaves as before. The range is 1 to 10.

- Below the threshold the member keeps its last good result, the group does not switch and conntrack is not flushed. A warning with the failure count goes to the log.
- Right after the first failure a confirming probe is scheduled 10 s later, so it does not wait for the normal interval.
- A member that has never succeeded is down at once.
- Any success resets the count.

### The probe does not depend on tunnel DNS

The probe host (`www.gstatic.com` and the like) is resolved once by the normal resolver and remembered (IPv4 and IPv6 separately). From then on the probe connects to the remembered address through `CURLOPT_RESOLVE` and never touches DNS. Every 10 minutes the address is refreshed: the lookup gets half of the time budget, and when the resolver does not answer the probe goes on with the remembered address and the lookup is not retried for 10 minutes. A failed connection to the remembered address marks it stale, and the next probe refreshes it. One attempt's timeout is capped at 15 s even if the config asks for more.

### The Xray watchdog

The watchdog runs on its own daemon thread, not in a task queue and not in the event loop. During the outage the daemon sat in D state and the executors were busy with probes, so a queued check would not have run. The thread only reads `/proc` and blocks on nothing: the pid comes from `/tmp/keen-pbr-sx-xray.pid`, the name from `/proc/PID/comm`, `VmRSS` and `VmSwap` from `/proc/PID/status`, and the descriptor count from a walk of `/proc/PID/fd`. No child processes and no shared locks. Memory is resident plus swapped out: under swapping `VmRSS` shrinks while the process stays heavy.

A check runs every `proxy.xray_watchdog_interval_s` seconds (default 15). The reasons for a restart, in the order checked:

1. the Xray process is not running;
2. memory is over `proxy.xray_max_rss_mb` (default 100 MB; strict, exactly at the limit does not restart);
3. more than `proxy.xray_max_fds` descriptors (default 1500);
4. a group that leads through `xrtun*` has had no live member for two checks in a row (the probe has already passed the hysteresis).

The restart is controlled: regenerate `xray.json`, `xray run -test`, start, wait for `xrtun`, then re-apply routes and firewall and probe every group at once. The old process gets SIGTERM first and, after 3 s, SIGKILL (up to 3 s more), so the restart cannot hang on a busy process or start a second Xray beside it. Restarts are spaced by `proxy.xray_restart_backoff_s` (default 120 s), doubling after each restart in a row up to one hour. While the pause lasts the reason is logged once and nothing restarts.

**The watchdog never switches the core to sing-box.** If a restart fails, sing-box stays off, the error is recorded in the core state, and the log line asks you to run `keen-pbr-sx core xray` after fixing the cause. `proxy.xray_watchdog: false` turns the watchdog off.

### What `status` shows

`keen-pbr-sx status` has a "Proxy core" section, and `keen-pbr-sx core status` and `core status --json` show an `xray` object: `pid`, `rss_kib`, `swap_kib`, `memory_kib` (the sum), `fds`, `restarts` (by the watchdog), `watchdog` (whether on), `max_rss_kib`, `max_fds` and `last_restart` (`reason`, `unix_time`, `ok`, or `null`).

### Full switch lines

Group switch lines (`old`, `new`, `reason`, conntrack action), conntrack flushes, probe failures, Xray restarts and watchdog actions are written in full to the normal log and to `/tmp/keen-pbr-sx-events.log`. The syslog/ndmc path truncates long lines. The file sits on tmpfs, in RAM, and does not wear flash. It rotates to `.1` at 256 KiB, so it takes at most 512 KiB.

## Packaging and the RAM warning

Xray is an optional Entware dependency, not a file in this repository. The packages to install are `xray` and `xray-core` (`opkg install xray`). `xray` is the init and config skeleton; `xray-core` is the binary. Detect with `xray version` and show that text on the Sing-box page next to the core control. Below `26.10.17` the switch is refused: that build still used gVisor for TUN. The page explains the refusal. It does not hide the control.

Read `MemTotal` from `/proc/meminfo`. If it is under 384 MiB, the core control shows a warning and still allows the switch. Hopper KN-3810 (MIPS, about 254 MiB) is under that line and is a machine the warning is meant to let through. Netcraze Giga and Titan (aarch64, 512 MiB–1 GiB) are not. The default remains sing-box.

## Recommendation

One core for the whole router. Not a hybrid, and not a per-node core, in the first version.

The TUN name is already the contract with policy routing, so a second process is possible later. It is the wrong default. Two cores means two resident binaries, two config writers, two restarts, and a split set of unsupported nodes. On the machines that need sing-box, the extra process is the thing we are trying to avoid. Hysteria2 no longer forces the split: Xray 26.10 speaks it. The nodes that still need Xray are the new VLESS features sing-box 1.14 does not implement.

Phase 1 is VLESS, including Reality, `xhttp` and VLESS Encryption, on that single Xray process, with the other protocols left unsupported while `core` is `xray`. They keep working when `core` is `sing-box`. Phase 2 maps VMess, Trojan, Shadowsocks, Hysteria2 and the remaining transports. Phase 3, only if a real config needs both cores at once, would be a per-node core. Do not start there.

Phase 1 is in the tree: the `proxy.core` setting, the VLESS generator (Reality, `xhttp`, VLESS Encryption, tcp/ws/grpc), `xrtun` names, `xray run -test -format json` before the switch, start and stop with rollback, the version block, the RAM warning, and the core control on the Sing-box page. Anything that is not VLESS is marked unsupported, with the reason naming Xray, until phase 2.

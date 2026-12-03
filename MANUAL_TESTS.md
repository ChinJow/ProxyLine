# ProxyLine manual tests

Checks that need elevation, real Linux/macOS hosts, or a live upstream. None of them run on the automated gate;
report each as *manual-pending* until someone has actually run it.

## WinDivert (Windows)

- WinDivert 2.2.2 (LGPLv3 / GPLv2) is linked **statically** (`third_party/windivert-sys`, patched memcpy/memset).
- The kernel driver `WinDivert64.sys` is embedded in the exe (`crates/proxyline-capture/driver/`) and written next to
  the exe when capture starts elevated. Source: official `WinDivert-2.2.2-A.zip` (SHA-256
  `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15`, uploaded by basil00); `x64\WinDivert64.sys`
  SHA-256 `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2`, Authenticode `Valid`.

### Spike (optional, D1)

```powershell
# elevated
scripts\spike-windivert.ps1            # builds + runs the windivert_spike example; expect "SPIKE PASS"
cargo test -p proxyline-capture -- --ignored windivert_opens_handles   # elevated; opens all 4 handles
```

Anything other than `SPIKE PASS` = report **BLOCKED (WinDivert spike failed)** and ask about wintun.
Known risk: insider build 26300 with HVCI may refuse the driver.

### AC12 on Windows

```powershell
# elevated; base.toml = a config with a working upstream and a pool "live", no [capture]/[[rules]]
scripts\ac12-windows.ps1 -BaseConfig base.toml -Pool live
```

The script creates the firewall rule `ProxyLine redirect` (inbound, `proxyline.exe`, TCP, redirect port only)
and prints it. It checks include mode, domain-over-app override, exclude mode and that an unreflected connect
to the redirect port is closed. Then by hand, from a **second LAN host**:
`Test-NetConnection <this-host-ip> -Port 18080` must fail (the `guard` handle drops genuine inbound traffic).
Optional: Chrome with an app rule, `https://api.ipify.org` shows the pool IP.

## AC12 on Linux (compile-only here)

Prereqs: root, `nft` (nftables) installed, a working upstream + pool `live` in the config.

1. Real IP: `curl -s https://api.ipify.org`.
2. `cp $(command -v curl) /tmp/curl-proxied`.
3. Config: `[capture] enabled=true, mode="include"`, rule `{ app = "curl-proxied" } -> { pool = "live" }`.
   `sudo proxyline run --capture`.
4. `sudo nft list table inet proxyline` shows `meta mark 0x5050 return`, `redirect to :<port>` and (block_quic
   with a non-Direct rule) `udp dport 443 drop`.
5. `/tmp/curl-proxied -s https://api.ipify.org` != real IP; `curl -s https://api.ipify.org` == real IP.
6. Add `{ domain = "api.ipify.org" } -> "direct"` above the app rule, restart: curl-proxied == real IP.
7. Exclude mode (`mode="exclude"`, `default_target = { pool = "live" }`, rule `{ app = "curl" } -> "direct"`):
   curl-proxied != real, curl == real.
8. Open relay: from another host, `nc -vz <host> <port>` must fail (listener binds 127.0.0.1 / ::1 only), and
   `curl http://127.0.0.1:<port>/` on the host must be closed immediately (no `SO_ORIGINAL_DST`).
9. Health checks/probes still work while capturing (they carry the mark): no loop in the logs.

Limitations: every TCP connection is spliced in userspace (Direct ones too); QUIC is dropped for **all** apps
while a non-Direct rule exists (nft cannot match a PID); captured UDP other than 443 is not proxied.

### Crash recovery (Linux)

A hard crash (SIGKILL, OOM kill) leaves the nft redirect in place: **all TCP is blackholed** until cleanup.
Panic, SIGINT, SIGTERM and SIGHUP clean up automatically. To recover:

```sh
sudo proxyline stop --cleanup                     # or, without the binary:
sudo nft delete table inet proxyline
```

Check: `kill -9 $(pidof proxyline)`, confirm `curl` hangs, run the cleanup, confirm `curl` works again.

## AC12 on macOS (compile-only here)

Prereqs: root (sudo), a working upstream + pool `live`.

1. Real IP: `curl -s https://api.ipify.org`; `cp /usr/bin/curl /tmp/curl-proxied` (codesign-copy is fine).
2. Same include / domain / exclude sequence as Linux, with `sudo proxyline run --capture`.
3. While running: `ifconfig` shows a `utunN` with `198.18.0.1`; `netstat -rn -f inet` shows `0/1` and `128.0/1`
   via `198.18.0.1`; `netstat -rn -f inet6` shows `::/1` and `8000::/1` via `fdfe:dcba:9876::1`; `route -n get default`
   still shows the physical interface. On a dual-stack network, `curl -6 https://api64.ipify.org` from a captured app
   shows the proxy's exit (or fails if the proxy has no IPv6), never the real IPv6 address.
4. QUIC: Chrome with an app rule falls back to TCP (UDP/443 dropped only for that app); other apps' UDP (DNS)
   still works.
5. Switch Wi-Fi <-> Ethernet while running: proxied traffic recovers within ~5 s (`IP_BOUND_IF` re-resolve).

Limitations: TCP runs through the userspace ipstack.

### Crash recovery (macOS)

The utun disappears with the process, and the kernel removes the routes bound to it. If routes are left over:

```sh
sudo proxyline stop --cleanup                     # or:
sudo route -n delete -net 0.0.0.0/1 198.18.0.1; sudo route -n delete -net 128.0.0.0/1 198.18.0.1
sudo route -n delete -inet6 -net ::/1 fdfe:dcba:9876::1; sudo route -n delete -inet6 -net 8000::/1 fdfe:dcba:9876::1
```

## GUI checklist

Filled in by M9.

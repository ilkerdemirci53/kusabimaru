# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `kusabi ports`: finds ports exposed beyond localhost by host processes (`/proc/net/*`),
  Docker containers and Kubernetes NodePort/LoadBalancer services and Ingresses (k3s, microk8s).
- Detection of Docker bypassing UFW (`ports/docker-ufw-bypass`), including ufw-docker setups:
  the `DOCKER-USER` wiring in `/etc/ufw/after*.rules` is detected and `ufw route` rules are
  evaluated on the container port.
- Context-aware severity: what the service is (databases, control plane, kubelet, metrics,
  SSH, VPN, web servers), how it is bound and what UFW allows.
- Web server recognition (nginx, apache2, httpd, caddy, haproxy, traefik, envoy) on 80/443.
- Category-specific remediation with the actual port and protocol.
- `kusabi kernel`: reports a pending reboot when a newer kernel of the running flavor is
  installed in `/boot` or `/var/run/reboot-required` exists, lists the waiting packages,
  rates it medium (high after 7 days) and one level lower with Canonical Livepatch or kpatch.
  Part of `kusabi scan`.
- Reachability hints: `--details` shows a `Verify` line (`nc -zv -w 3 <ip> <port>`, or
  `nmap -sU` for UDP) and the default report ends with one `nmap -Pn` command per address.
  The address comes from the bind address, the host's interfaces or the LoadBalancer IP;
  no external service is contacted.
- `kusabi scan`: runs every implemented module in one report.
- Notifications: `kusabi notify slack|status`, `--remove`, and `kusabi scan --notify`
  sending only new and resolved findings at or above `--notify-on`.
- Accepted risks: `kusabi accept list|add|remove` and `/etc/kusabi/accept.yaml` with a
  required reason and an expiry date at most one year ahead; accepted findings are listed
  separately, never fail `--fail-on` and are not notified.
- Optional login summary: `kusabi motd install|remove` adds `/etc/update-motd.d/60-kusabi`,
  which prints the summary written by `kusabi scan --notify` (never scans at login);
  `--min-severity` (default `medium`, stored in `/etc/kusabi/config.json`) sets what is counted.
- `kusabi setup`: asks for the daily timer (default yes), Slack notifications (default no) and
  the login summary (default yes), skips what is already enabled (`--reconfigure` asks again)
  and ends with a summary and the next timer run. Non-interactive with `--timer`/`--no-timer`,
  `--motd`/`--no-motd`, `--yes` and `--slack-stdin` (the webhook is never a flag);
  `--remove` undoes it and keeps accepted risks.
- `kusabi install-timer`: installs a hardened systemd service and daily timer after showing the
  plan and asking (`--yes`), writes the units atomically (0644), runs `systemctl daemon-reload`
  and `enable --now kusabi.timer` and shows the next run. Differing units are shown as a diff
  first; `--dry-run` only prints them, `--remove` disables and deletes them.
- `kusabi accept add` without flags on a terminal: pick an open finding by number, enter reason
  and expiry (default 90 days), confirm. `--id "<rule> · <resource>"` takes the ID line of
  `--details`. An ID that matches no current finding is refused with the closest IDs of the
  same rule; `--force` adds it anyway. `accept remove` takes `--id` too.
- `scan --notify` logs one line per notifier to stderr (the journal):
  `slack: sent (1 new, 0 resolved)`, `slack: nothing new` or `slack: failed (<reason>)`.
- `make test-race`; CI runs `go test -race ./...` through it.
- `install.sh` and the `.deb` package end with "Run 'sudo kusabi setup' to enable daily checks
  and notifications."; they enable nothing themselves.
- Release notice on stderr when a newer version exists (cached for 24 hours, opt-out with
  `KUSABI_NO_UPDATE_CHECK=1`; never updates itself) and an up-to-date check in `kusabi version`.
- Terminal report grouped by severity, one row per finding, "How to fix" section, `--all`
  for info findings, `--details`/`-v` with `Risk`, `Why`, `Fix` and `ID` lines, at most
  100 columns wide; colors follow `NO_COLOR` and `TERM=dumb`.
- JSON and SARIF output (`--output json|sarif`); accepted findings carry `"accepted"` in
  JSON and a SARIF `suppressions` entry.
- `--fail-on <severity>` exit codes (0 ok, 1 findings, 2 runtime error) and
  `--docker-socket` for rootless Docker.
- `install.sh` with SHA-256 verification, `.deb` packages, `make install`/`make uninstall`.

### Changed

- JSON output: the `detail` field of a finding is split into `risk` (why this kind of issue
  is dangerous) and `why` (what makes it apply on this host).
- `kusabi install-timer` now installs the units (after confirmation); the old behavior is
  `--dry-run`.
- Accepted findings are listed with their normal row (port, service, source) and a dim
  `accepted until <date> · <reason>` line; only the reason is shortened, `--details` adds the ID.
- Slack messages: "🔴 N new findings on <host>" and/or "✅ N findings resolved on <host>"
  (no zero counts), one short line per finding (`[HIGH] Redis 6379/tcp · container cache`) and
  "Run `sudo kusabi scan` on <host> for details" at the end.
- The login summary counts MEDIUM and above by default (LOW was counted before).
- Reachability hints (`Verify` lines and the `nmap` summary) are only printed when stdout is a
  terminal and never with `scan --notify`, so logs stay free of them.
- The note about a stale acceptance suggests `kusabi accept remove --id "..."`.

### Fixed

- `kusabi accept remove` printed "Removing ..." before finding out that nothing matched. It
  now checks first and prints only "No accepted risk matches ..." (exit code 2), or "Removed ...".
- Reachability hints on failover hosts: a floating IP configured on `lo` (or a secondary IP)
  could be picked as the address to test, so on the standby server the hint probed the active
  one. The address now comes from the interface of the default route (`/proc/net/route`,
  `/proc/net/ipv6_route`), else the first public address as before; public IPs on loopback and
  secondary IPs are never used for ports bound to all interfaces and are listed under the
  commands ("... is also configured on this host (floating or secondary IP) ..."). Ports bound
  to a specific IP and LoadBalancer IPs keep their address.
- A test could fail while removing its temporary directory because the background update
  check wrote its cache after the test ended; tests now wait for it (`update.Checker.Wait`).

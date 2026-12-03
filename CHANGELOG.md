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
  which prints the summary written by `kusabi scan --notify` (never scans at login).
- `kusabi install-timer`: prints a hardened systemd service and daily timer (dry run).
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

### Fixed

- A test could fail while removing its temporary directory because the background update
  check wrote its cache after the test ended; tests now wait for it (`update.Checker.Wait`).

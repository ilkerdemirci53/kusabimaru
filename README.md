# kusabimaru

> A small blade for keeping your servers in check.

**kusabimaru** is an open-source DevOps toolkit for Ubuntu/Debian VPS and VDS hosts. It inspects your host, Docker containers and Kubernetes (k3s, microk8s) workloads, then tells you what needs attention. Single binary, no dependencies.

*Kusabi* (楔) means "wedge" in Japanese: the small piece that holds everything in place.

## Modules

| Command | What it does |
|---|---|
| `kusabi ports` | Finds publicly exposed ports on the host, containers and services, and catches Docker bypassing UFW |
| `kusabi kernel` | Tells you when a reboot is pending: a newer kernel is installed than the one running, or updates asked for a restart |
| `kusabi eol` | *(planned)* Detects end-of-life OS, base images and runtimes (Node, Python, PHP, Postgres...) |
| `kusabi cron` | *(planned)* Watches host crontabs, systemd timers, container crons and CronJobs for missed or failed runs |

More modules are on the way. Have an idea? Open an issue.

## Quick start

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ilkerdemirci53/kusabimaru/main/install.sh | bash
sudo kusabi setup
```

`kusabi setup` asks three questions: run the checks daily with a systemd timer (default yes), send new findings to Slack (default no) and show a short summary at SSH login (default yes). Then it shows what it did and when the timer runs next. Nothing is enabled until you answer. Run `sudo kusabi scan` any time for the full report.

## Install

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ilkerdemirci53/kusabimaru/main/install.sh | bash
```

The script downloads the latest release for your architecture (amd64/arm64), verifies its SHA-256 checksum and installs `kusabi` to `/usr/local/bin`. A `.deb` package is attached to every release as well. Neither enables anything: both end with the hint to run `sudo kusabi setup`.

`kusabi setup` also runs without a terminal: choose with `--timer`/`--no-timer` and `--motd`/`--no-motd`, or take the defaults with `--yes`. The Slack webhook URL is only read from stdin (`--slack-stdin`), never from a flag. Components that are already enabled are skipped (`--reconfigure` asks again), and `sudo kusabi setup --remove` removes the timer, the login summary and the notification settings (accepted risks are kept).

```bash
sudo kusabi setup --yes                                   # timer + login summary, no Slack
echo "$WEBHOOK" | sudo kusabi setup --timer --no-motd --slack-stdin
```

## Usage

```bash
kusabi scan               # run every module, one combined report
kusabi ports              # exposed ports, grouped by severity
kusabi ports --all        # also show info findings (ingresses, the ingress controller, ...)
kusabi ports --details    # Risk, Why, Fix, Verify and ID of every finding (-v)
kusabi kernel             # is a reboot pending? (newer kernel installed, /var/run/reboot-required)
kusabi eol --output json  # JSON output for pipelines
kusabi ports -o sarif     # SARIF for code scanning tools
sudo kusabi setup         # enable the daily timer, notifications and the login summary
sudo kusabi install-timer # only the daily systemd timer (--dry-run prints the units, --remove removes it)
```

The checks are read-only: they never change your system. Only `kusabi setup`, `kusabi install-timer`, `kusabi notify`, `kusabi accept` and `kusabi motd` write configuration, and only after saying what they will do (plus a small update-check cache, see below). Run it with `sudo` for a complete report; without root it warns and skips what it cannot read (process names, UFW rules, the Docker socket, k3s/microk8s kubeconfigs).

By default kusabi exits `0` whenever it runs successfully. In CI or scripts add `--fail-on <severity>` (e.g. `--fail-on high`) to exit `1` when a finding is at or above that level; `2` always means a runtime error. The terminal report fits your terminal width and is colored only on a terminal; colors follow [`NO_COLOR`](https://no-color.org) and `TERM=dumb`. JSON and SARIF contain the full findings. Lines are at most 100 characters, however wide the terminal. For rootless Docker pass `--docker-socket /run/user/<uid>/docker.sock`.

**Docker and UFW.** Docker publishes ports with its own iptables rules, before UFW's, so `ufw deny` does not protect a published port; kusabi reports that as `ports/docker-ufw-bypass`. If you wired UFW into Docker's `DOCKER-USER` chain with [ufw-docker](https://github.com/chaifeng/ufw-docker), kusabi detects it in `/etc/ufw/after.rules` and evaluates your `ufw route` rules instead: they match the container port (after Docker's DNAT), so for `-p 8080:80` write `ufw route allow proto tcp from <ip> to any port 80`. Without ufw-docker, route rules have no effect on Docker traffic and kusabi says so. Web servers (nginx, apache2, httpd, caddy, haproxy, traefik, envoy) on 80/443 are reported as low, or info when UFW allows them; 8080/8443 stay medium because they usually serve admin panels or development servers.

**Is it really reachable?** kusabi sees what listens and what the host firewall says, but not your provider's firewall. Every exposed TCP finding in `--details` has a `Verify` line (`nc -zv -w 3 <ip> <port>`), and the default report ends with one `nmap -Pn -p <ports> <ip>` command per address. Run them from a network that is *not* on your firewall allowlist, such as a phone hotspot; from the server itself or over your VPN everything looks open. `Connected`/`open` means reachable, a timeout (`filtered`) means a firewall drops it, `refused` (`closed`) means reachable but nothing answers. The address is the one the port is bound to, a LoadBalancer's external IP, or the host's public address read from its network interfaces: the one on the interface of the default route (`/proc/net/route`, else `/proc/net/ipv6_route`), else the first public IPv4 (else IPv6) address. Public addresses on `lo` (floating IPs of failover setups) and further addresses on the same interface (secondary IPs) are never picked for that, since they may currently route to another server; the report names them under the commands so you can verify them separately; kusabi never asks an external "what is my IP" service, so behind NAT you'll see `<server-ip>` and fill it in yourself. Without nmap, test ports one at a time: `for p in 22 6443; do nc -zv -w 3 <ip> $p; done`. UDP can't be tested reliably with nc; use `nmap -sU -p <port> <ip>`. These hints are only printed on a terminal: piped output, logs and `scan --notify` (the timer's journal) leave them out.

**Pending reboots.** `kusabi kernel` compares the running kernel (`/proc/sys/kernel/osrelease`) with the newest `/boot/vmlinuz-*` of the same flavor, and reads `/var/run/reboot-required` and `reboot-required.pkgs`. A pending reboot is medium, and high once it has waited 7 days (counted from `reboot-required`, else from the new kernel's file). With Canonical Livepatch or kpatch active (`/sys/kernel/livepatch`) it is one level lower. If the versions can't be compared (e.g. an empty `/boot` in a container) kusabi says so instead of guessing.

**The daily timer.** `sudo kusabi install-timer` (or `kusabi setup`) shows what it will do and asks first (`--yes` skips the question), then writes `/etc/systemd/system/kusabi.service` and `kusabi.timer` (mode 0644, atomically), runs `systemctl daemon-reload` and `systemctl enable --now kusabi.timer` and shows the next run. If units are already installed and differ, you see the difference before anything is replaced; identical units are reported as already installed. `--dry-run` only prints the units, `--remove` disables the timer and deletes them. The service runs the binary you invoked (it must be owned by root and not writable by anyone else, since it runs as root every day).

The timer runs `kusabi scan --notify` once a day. Findings are delivered as deduplicated notifications (see below), so the unit only enters the `failed` state when the scan itself breaks (exit `2`), which is what `OnFailure=` or your monitoring should alert on. The unit keeps systemd hardening on but leaves exactly what the checks need: the Docker socket (`AF_UNIX`), the Kubernetes API and Slack (`AF_INET`/`AF_INET6`), read access to `/root/.kube/config` and `/etc/rancher/k3s/k3s.yaml`, and the capabilities to read other processes' `/proc/<pid>/fd`.

When a new kusabi release is published, interactive runs print a short notice on stderr (checked at most once a day, cached in `~/.cache/kusabi/update.json`; kusabi never updates itself). It is skipped for JSON/SARIF output, `scan --notify`, in CI (`CI` set) and when stderr is not a terminal; `kusabi version` also reports whether you are up to date. Set `KUSABI_NO_UPDATE_CHECK=1` to disable it entirely.

## Accepting a finding

Some findings are deliberate: a Postgres port that your provider firewall only opens to a VPN IP, for example. Record that decision instead of living with the noise. The easiest way is interactive:

```bash
sudo kusabi accept add
```

It lists the open findings with numbers, asks which one, why it is acceptable and until when (default: 90 days from today), shows a summary and saves only after you confirm.

In scripts, name the finding by its ID. With `--details` every finding ends with an ID line, `<rule> · <resource>`:

```
  5432/tcp  PostgreSQL · container perapilot_test-postgres-1 · all interfaces
    Risk   An exposed PostgreSQL server invites password brute force and attacks on unpatched versions.
    Why    Container perapilot_test-postgres-1 (image postgres:17) publishes 5432/tcp on all interfaces. ...
    Fix    If it only needs local access, publish it on localhost instead ...
    ID     ports/docker-ufw-bypass · container perapilot_test-postgres-1 0.0.0.0:5432->5432/tcp
```

Copy the whole ID into `--id` (quote it), then add why and until when:

```bash
sudo kusabi accept add --id "ports/docker-ufw-bypass · container perapilot_test-postgres-1 0.0.0.0:5432->5432/tcp" \
  --reason "Only reachable via VPN IP (Hetzner Cloud Firewall)" --expires 2027-06-01
sudo kusabi accept list     # active / expiring soon / expired / stale
sudo kusabi accept remove --id "ports/docker-ufw-bypass · container perapilot_test-postgres-1 0.0.0.0:5432->5432/tcp"
```

`--rule` and `--resource` (the parts before and after ` · `) still work, but not together with `--id`. Before saving, `accept add` runs the finding's module: an ID that matches no current finding is refused and the closest IDs of the same rule are shown, so a typo never creates an acceptance that silently does nothing. Add `--force` to accept it anyway, for example for a container that is not running yet. `accept remove` exits `2` with `No accepted risk matches ...` when there is nothing to remove.

Acceptances live in `/etc/kusabi/accept.yaml` (root only, mode 0600; a looser or symlinked file is refused). You can also edit it by hand:

```yaml
- rule: ports/docker-ufw-bypass
  resource: "container perapilot_test-postgres-1 0.0.0.0:5432->5432/tcp"
  reason: "Only reachable via VPN IP (Hetzner Cloud Firewall)"
  expires: 2027-06-01
```

- `reason` and `expires` are required and `expires` may be at most one year ahead, so every decision gets reviewed again. An invalid entry (or one with an unknown field) is ignored with a warning; the rest of the file still applies.
- Rule and resource must match exactly.
- Accepted findings are not hidden: they are listed under "Accepted" at the end of the report, each as the usual row (port, service, source) followed by a dim `accepted until <date> · <reason>` line; `--details` adds the full ID. They do not count for `--fail-on` and are not sent as notifications. JSON output marks them with `"accepted": {"reason", "expires"}` and SARIF with a `suppressions` entry (`kind: external`).
- When an acceptance expires the finding comes back with its normal severity, `(acceptance expired YYYY-MM-DD)` in its title, and is notified as new. kusabi warns 30 days before that, and points out acceptances that no longer match any finding (stale) so you can clean them up.
- Without root the file cannot be read, so every finding is shown as open.

## Notifications (optional)

```bash
sudo kusabi notify slack            # asks for the webhook URL, sends a test message, then saves it
sudo kusabi notify status           # shows which notifiers are configured (never the URL)
sudo kusabi notify slack --remove   # removes it
sudo kusabi scan --notify           # sends new and resolved findings (default: --notify-on high)
```

The webhook URL is only asked interactively (or read as one line from stdin), never as a flag, so it does not end up in shell history or `ps`. It is stored in `/etc/kusabi/config.json` (root only, mode 0600). Only `https://hooks.slack.com/services/...` URLs are accepted. kusabi remembers what it already reported in `/var/lib/kusabi/state.json` and only sends a message when findings appear or are resolved:

```
🔴 2 new findings on vps1
• [HIGH] Redis 6379/tcp · container cache
• [HIGH] Reboot required · kernel 6.8.0-31 → 6.8.0-45

✅ 1 finding resolved on vps1
• [MEDIUM] SSH 22/tcp · sshd

Run `sudo kusabi scan` on vps1 for details
```

Every `scan --notify` writes one line per notifier to stderr, so the timer's journal (`journalctl -u kusabi`) shows what happened: `slack: sent (1 new, 0 resolved)`, `slack: nothing new` or `slack: failed (<reason>)`; the webhook URL never appears. A failed notification never changes the scan's exit code. Without a configuration, `--notify` does nothing.

### Adding a notifier

Telegram, Discord and others plug in the same way as Slack:

1. Create `internal/notify/<name>/` with a type implementing `notify.Provider` (`Name`, `Description`, `Fields`, `New`) and a `notify.Notifier` (`Name`, `Send`).
2. Add one line to `internal/notify/providers/providers.go`. `kusabi notify <name>`, `--remove` and `status` are generated from it.

See [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-notifier) for the rules.

## Login summary (optional)

```bash
sudo kusabi motd install                      # writes /etc/update-motd.d/60-kusabi (Ubuntu, Debian)
sudo kusabi motd install --min-severity high  # count only HIGH and CRITICAL findings
sudo kusabi motd remove                       # removes it and the stored summary
```

At SSH login you then see at most two lines:

```
⚔ kusabi: 2 critical, 5 high · reboot required (kernel 6.8.0-45, waiting 19 days)
  Run: sudo kusabi scan
```

Nothing is scanned at login. `kusabi scan --notify` (the daily timer) writes the summary to `/var/lib/kusabi/motd` (mode 0644, replaced atomically), and the login script only prints it with fixed `find`/`cat` commands: no variables, nothing else is run. It counts open findings at or above `--min-severity` (default `medium`, saved in `/etc/kusabi/config.json`); accepted and info findings are never counted, nothing is shown when no finding reaches the threshold, and if the summary is older than 48 hours you see `kusabi summary is stale (last scan: <date>)` instead. It is off until you install it (or say yes in `kusabi setup`).

## Development

```bash
make build             # static linux binary ./kusabi
make test              # unit and golden-file tests (no Docker or Kubernetes needed)
make test-race         # the same with the race detector (needs gcc)
make lint && make vuln # golangci-lint (incl. gosec) and govulncheck
sudo make install      # install ./kusabi as /usr/local/bin/kusabi (mode 0755)
make install PREFIX=~/.local   # or install somewhere else
sudo make uninstall    # remove it
```

`make install` copies the binary built by `make build`, so the build never runs as root.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a module or a notifier and [TODO.md](TODO.md) for the roadmap.

## License

MIT

---

*Not affiliated with FromSoftware. No shinobi were harmed in the making of this tool. Hesitation is defeat, so go patch your servers.*

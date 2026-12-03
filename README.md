# kusabimaru

> A small blade for keeping your servers in check.

**kusabimaru** is an open-source DevOps toolkit for Ubuntu/Debian VPS and VDS hosts. It inspects your host, Docker containers and Kubernetes (k3s, microk8s) workloads, then tells you what needs attention. Single binary, no dependencies.

*Kusabi* (楔) means "wedge" in Japanese: the small piece that holds everything in place.

## Modules

| Command | What it does |
|---|---|
| `kusabi ports` | Finds publicly exposed ports on the host, containers and services, and catches Docker bypassing UFW |
| `kusabi eol` | *(planned)* Detects end-of-life OS, base images and runtimes (Node, Python, PHP, Postgres...) |
| `kusabi cron` | *(planned)* Watches host crontabs, systemd timers, container crons and CronJobs for missed or failed runs |

More modules are on the way. Have an idea? Open an issue.

## Install

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ilkerdemirci53/kusabimaru/main/install.sh | bash
```

The script downloads the latest release for your architecture (amd64/arm64), verifies its SHA-256 checksum and installs `kusabi` to `/usr/local/bin`. A `.deb` package is attached to every release as well.

## Usage

```bash
kusabi scan               # run every module, one combined report
kusabi ports              # exposed ports, grouped by severity
kusabi ports --all        # also show info findings (ingresses, the ingress controller, ...)
kusabi ports --details    # full explanation of every finding (-v)
kusabi eol --output json  # JSON output for pipelines
kusabi ports -o sarif     # SARIF for code scanning tools
kusabi install-timer      # preview the systemd timer that runs `kusabi scan` daily (dry run for now)
```

The checks are read-only: they never change your system. Only `kusabi notify` writes configuration, and only after saying what it will do (plus a small update-check cache, see below). Run it with `sudo` for a complete report; without root it warns and skips what it cannot read (process names, UFW rules, the Docker socket, k3s/microk8s kubeconfigs).

By default kusabi exits `0` whenever it runs successfully. In CI or scripts add `--fail-on <severity>` (e.g. `--fail-on high`) to exit `1` when a finding is at or above that level; `2` always means a runtime error. The terminal report fits your terminal width and is colored only on a terminal; colors follow [`NO_COLOR`](https://no-color.org) and `TERM=dumb`. JSON and SARIF contain the full findings. For rootless Docker pass `--docker-socket /run/user/<uid>/docker.sock`.

The timer runs `kusabi scan --notify` once a day. Findings are delivered as deduplicated notifications (see below), so the unit only enters the `failed` state when the scan itself breaks (exit `2`), which is what `OnFailure=` or your monitoring should alert on. The unit keeps systemd hardening on but leaves exactly what the checks need: the Docker socket (`AF_UNIX`), the Kubernetes API and Slack (`AF_INET`/`AF_INET6`), read access to `/root/.kube/config` and `/etc/rancher/k3s/k3s.yaml`, and the capabilities to read other processes' `/proc/<pid>/fd`.

When a new kusabi release is published, interactive runs print a short notice on stderr (checked at most once a day, cached in `~/.cache/kusabi/update.json`; kusabi never updates itself). It is skipped for JSON/SARIF output, `scan --notify`, in CI (`CI` set) and when stderr is not a terminal; `kusabi version` also reports whether you are up to date. Set `KUSABI_NO_UPDATE_CHECK=1` to disable it entirely.

## Notifications (optional)

```bash
sudo kusabi notify slack            # asks for the webhook URL, sends a test message, then saves it
sudo kusabi notify status           # shows which notifiers are configured (never the URL)
sudo kusabi notify slack --remove   # removes it
sudo kusabi scan --notify           # sends new and resolved findings (default: --notify-on high)
```

The webhook URL is only asked interactively (or read as one line from stdin), never as a flag, so it does not end up in shell history or `ps`. It is stored in `/etc/kusabi/config.json` (root only, mode 0600). Only `https://hooks.slack.com/services/...` URLs are accepted. kusabi remembers what it already reported in `/var/lib/kusabi/state.json` and only sends a message when findings appear or are resolved. A failed notification prints a warning but never changes the scan's exit code. Without a configuration, `--notify` does nothing.

### Adding a notifier

Telegram, Discord and others plug in the same way as Slack:

1. Create `internal/notify/<name>/` with a type implementing `notify.Provider` (`Name`, `Description`, `Fields`, `New`) and a `notify.Notifier` (`Name`, `Send`).
2. Add one line to `internal/notify/providers/providers.go`. `kusabi notify <name>`, `--remove` and `status` are generated from it.

See [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-notifier) for the rules.

## Development

```bash
make build             # static linux binary ./kusabi
make test              # unit and golden-file tests (no Docker or Kubernetes needed)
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

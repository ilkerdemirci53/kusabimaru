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
kusabi ports              # human-readable table
kusabi eol --output json  # JSON output for pipelines
kusabi ports -o sarif     # SARIF for code scanning tools
kusabi install-timer      # preview the systemd timer that runs checks periodically (dry run for now)
```

kusabi is read-only: it never changes your system. Run it with `sudo` for a complete report; without root it warns and skips what it cannot read (process names, UFW rules, the Docker socket, k3s/microk8s kubeconfigs).

By default kusabi exits `0` whenever it runs successfully. In CI or scripts add `--fail-on <severity>` (e.g. `--fail-on high`) to exit `1` when a finding is at or above that level; `2` always means a runtime error. Colors follow [`NO_COLOR`](https://no-color.org). For rootless Docker pass `--docker-socket /run/user/<uid>/docker.sock`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a module and [TODO.md](TODO.md) for the roadmap.

## License

MIT

---

*Not affiliated with FromSoftware. No shinobi were harmed in the making of this tool. Hesitation is defeat, so go patch your servers.*

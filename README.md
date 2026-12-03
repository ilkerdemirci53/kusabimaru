# kusabimaru

> A small blade for keeping your servers in check.

**kusabimaru** is an open-source DevOps toolkit for Ubuntu/Debian VPS and VDS hosts. It inspects your host, Docker containers and Kubernetes (k3s, microk8s) workloads, then tells you what needs attention. Single binary, no dependencies.

*Kusabi* (楔) means "wedge" in Japanese: the small piece that holds everything in place.

## Modules

| Command | What it does |
|---|---|
| `kusabi ports` | Finds publicly exposed ports on the host, containers and services, and catches Docker bypassing UFW |
| `kusabi eol` | Detects end-of-life OS, base images and runtimes (Node, Python, PHP, Postgres...) |
| `kusabi cron` | Watches host crontabs, systemd timers, container crons and CronJobs for missed or failed runs |

More modules are on the way. Have an idea? Open an issue.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/<user>/kusabimaru/main/install.sh | sh
```

## Usage

```bash
kusabi ports              # human-readable table
kusabi eol --output json  # JSON output for pipelines
kusabi install-timer      # run checks periodically via systemd
```

## License

MIT

---

*Not affiliated with FromSoftware. No shinobi were harmed in the making of this tool. Hesitation is defeat, so go patch your servers.*

# TODO

## eol: end-of-life detection

Goal: flag operating systems, container base images and runtimes that are out of support.

- Data source: the [endoflife.date](https://endoflife.date/docs/api) API (`/api/<product>.json`).
  - HTTPS only, fixed host, request timeout, response size limit, strict JSON decoding.
  - Product names come from a fixed allow-list, never interpolated from untrusted input
    without validation.
- Cache responses on disk (e.g. `/var/cache/kusabi/eol/<product>.json`, mode 0600) with a TTL
  (24h) and fall back to a stale cache when offline. Cache paths are built from the allow-list
  only, so no path traversal.
- Checks:
  - Host OS: parse `/etc/os-release` (`ID`, `VERSION_ID`) → `ubuntu`, `debian` cycles.
  - Base images: Docker image metadata (`org.opencontainers.image.*` labels, `/etc/os-release`
    inside the image via the read-only API) for running containers.
  - Runtimes: well-known image names and tags (`node`, `python`, `php`, `postgres`, `redis`,
    `mysql`, `nginx`...), and Kubernetes pod images.
- Severity: `high` when EOL has passed, `medium` within 90 days, `low` when only security
  support remains.
- Needs a new `discovery.Docker` method (image inspect) and a small HTTP client interface so
  tests use fixtures.

## cron: scheduled job monitoring

Goal: notice scheduled jobs that stopped running or keep failing.

- Sources:
  - Host crontabs: `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*` (root only).
  - systemd timers: unit files plus last trigger and result, read from files or the systemd
    D-Bus API (read-only), no shelling out to `systemctl`.
  - Container crons: crontab files inside running containers (read-only Docker API).
  - Kubernetes CronJobs: `lastScheduleTime`, `lastSuccessfulTime`, failed Jobs (get/list only).
- State in SQLite (pure-Go driver to keep `CGO_ENABLED=0`, e.g. `modernc.org/sqlite`) at
  `/var/lib/kusabi/state.db` (mode 0600): job identity, expected schedule, last seen run and
  outcome, so missed runs can be detected across invocations.
  - This is the first module that writes state; keep writes limited to kusabi's own directory.
- Findings: missed runs (`medium`), repeated failures (`high`), jobs that never ran (`low`).

## Platform

- `install-timer`: actually install the units after explicit confirmation (`--yes`), offer
  notification setup via the shared `setupNotifier` flow, write
  atomically with mode 0644, and support `--uninstall`.
- More notifiers (Telegram, Discord) through `internal/notify/providers`.
- Firewall provider integration, starting with Hetzner Cloud Firewall (read-only API token),
  built like the notifiers: one package per provider behind a small interface. Adjust the
  severity of port findings to their real reachability.
- v0.3: `kusabi ui`, a TUI built with Bubble Tea + Lip Gloss: pixel art logo, one tab per
  module, Enter for details, q to quit. The default CLI output stays as it is.
- Sign releases (cosign / GitHub artifact attestations) and verify signatures in `install.sh`.
- Consider replacing client-go (most of the ~28 MB binary) with a minimal REST client that only
  lists Services and Ingresses, keeping the guarded transport and kubeconfig restrictions.

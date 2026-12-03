# CLAUDE.md

Guidance for Claude Code (and other contributors) working in this repository.

## Project

**kusabimaru** is an open-source (MIT) DevOps toolkit for Ubuntu/Debian VPS/VDS hosts.
It inspects the host, Docker containers and Kubernetes (k3s, microk8s) workloads and reports findings.

- Go module: `github.com/ilkerdemirci53/kusabimaru`
- Binary: `kusabi` (cobra CLI)
- Targets: Linux only, `amd64` + `arm64`, `CGO_ENABLED=0`, single static binary.

## Hard rules

- **Never run git commit, push, tag or branch operations.** Only create/edit files. The maintainer commits.
- **Security is the top priority.** Code with a security flaw is never acceptable.
- Code must be readable, maintainable and scalable: new modules are added continuously.
- Keep comments minimal. Code should explain itself; comment only to explain *why*, plus short godoc on exported identifiers.
- All identifiers, log and output messages are in English.
- Keep dependencies minimal; prefer the standard library.
- Keep `README.md` content; only update parts that contradict the implementation.

## Working rules (for assistants)

- Edit files only with the editor tools (Edit/Write). Never edit files with `sed`/`head`/`awk` chains or shell redirection (`>`, `>>`, `mv tmp file`): a broken chain once truncated a source file.
- If a file gets corrupted, do not rebuild it yourself (not from git either). Stop and tell the maintainer.
- When the work is done, report per requested section what was done, and state explicitly anything that was not done or done differently.

## Layout

```
cmd/kusabi/main.go       entry point (wires dependencies, exit codes)
internal/cli/            root command, global flags, one file per subcommand
internal/module/         Module interface + registry
internal/report/         Finding model + renderers (table/json/sarif)
internal/discovery/      Env: Docker and Kubernetes client detection, privilege info, interface addresses
internal/modules/<name>/ one package per module (ports, kernel, eol, cron, ...)
internal/notify/         Notifier/Provider interfaces, secure config + state store, dedup
internal/notify/<name>/  one package per notifier (slack, ...), registered in notify/providers
internal/accept/         accepted risks (/etc/kusabi/accept.yaml): load, validate, add/remove, apply to a report
internal/securefile/     trusted root-owned files (0700 dir, 0600 file by default, owner check, no symlinks, atomic writes)
internal/motd/           optional login summary: static update-motd script + summary file written by scan --notify
internal/timer/          systemd units for the daily scan: generate, compare/diff, install/remove via systemctl
internal/update/         release check (GitHub releases/latest, 24h cache, notice only, never self-updates)
```

`kusabi scan` runs every module in one report (exit 2 on any module error, else 1 on `--fail-on`, else 0); `--notify` sends new/resolved findings at or above `--notify-on`, logs one `<notifier>: sent|nothing new|failed (...)` line per notifier to stderr and refreshes the login summary if `kusabi motd install` was run. `kusabi accept list|add|remove` manages accepted risks (root only; `add` is interactive without flags on a terminal, takes `--id`, and refuses IDs that match no current finding unless `--force`). `kusabi setup` is the wizard (timer, Slack, login summary; `--remove` undoes it) and reuses the `install-timer`, `notify` and `motd` code paths. User-visible changes go into `CHANGELOG.md` (Keep a Changelog, "Unreleased").

## Architecture

```go
type Module interface {
    Name() string
    Description() string
    Ready() bool // false for placeholders; kusabi scan skips them
    Run(ctx context.Context, env *discovery.Env) (module.Result, error) // Findings, Notes, OK
}
```

- Adding a module = new package under `internal/modules/` + one line in the registry. CLI subcommands are generated from the registry.
- Modules never import each other; shared needs live in common `internal/` packages.
- Everything touching the outside world (filesystem, `/proc`, Docker, Kubernetes, firewall) sits behind small interfaces so modules can be tested with fakes.
- No global state, no side effects in `init()`. Pass dependencies explicitly.
- Every operation takes a `context.Context`; network and daemon calls have timeouts.

## Security requirements

- Read-only by default; checks never change the system. Mutating commands (`setup`, `install-timer`, `notify <service>`, `notify ... --remove`, `accept add|remove`, `motd install|remove`) require root and state what they will do. Confirmations go through `Config.confirmAction`: without a terminal nothing is assumed, the user passes `--yes` or explicit flags. Package installs (`install.sh`, `.deb`) enable nothing; they only print the `sudo kusabi setup` hint.
- Timer (`internal/timer`): the only external command is `/usr/bin/systemctl` (`/bin/systemctl` without merged /usr) via `exec.CommandContext` with fixed arguments (`daemon-reload`, `enable --now`/`restart`/`disable --now kusabi.timer`, `show ... NextElapseUSecRealtime`), a minimal environment and size-limited, sanitized output. Units are written atomically (0644) into a root-owned directory that is not group/other-writable; existing units are read size-limited without following symlinks and shown as a diff before being replaced. `ExecStart` is the running binary (`os.Executable`, validated by `timer.ValidBinaryPath`, never a fallback path for a real install); the binary and its directory must be owned by root and not group/other-writable, since the timer runs it as root.
- Setup (`kusabi setup`): the Slack webhook is only read from stdin (interactive prompt or `--slack-stdin`), never from flags; `--remove` never touches `accept.yaml`.
- Firewall (`internal/firewall`): read files only (`/etc/ufw/user*.rules` incl. route rules, `/etc/ufw/after*.rules` for the ufw-docker `DOCKER-USER` wiring); never run `ufw` or `iptables`. Route rules are matched on the container port (post-DNAT). Unreadable files mean "no ufw-docker" (the conservative assumption).
- Accepted risks (`internal/accept`): `/etc/kusabi/accept.yaml` follows the same file rules as `config.json` (via `internal/securefile`). YAML via `go.yaml.in/yaml/v3` (already a transitive dependency), parsed as nodes with a size limit; unknown fields or invalid values make only that entry invalid (warning). `reason` and `expires` (at most one year ahead) are required; matching is exact on rule + resource. An unusable file never hides findings. Accepted findings never count for `--fail-on` or notifications; expired ones come back with their severity.
- Notifications (`internal/notify`): secrets only via interactive prompt/stdin, never flags/args/env; stored in `/etc/kusabi/config.json` (dir 0700, file 0600, root-owned, atomic writes, rejected if looser or not root-owned); never printed, logged or put in errors (use `notify.Redact`). Notification failures never change the scan exit code.
- No shell execution (`sh -c`, etc.). External commands: `exec.CommandContext` with a fixed absolute binary path and a fixed argument list; never mix user input into commands.
- Validate any file path built from user input against path traversal.
- Treat data from `/proc`, Docker and Kubernetes as untrusted: return errors instead of panicking, enforce size limits.
- Never print secrets (env vars, tokens, kubeconfig contents).
- Update check: GET only, no auth, 2s timeout, size-limited, only `tag_name` (validated `^vd+.d+.d+$`) is used; links come from fixed templates; skipped for dev builds, json/sarif, `scan --notify`, `CI`, `KUSABI_NO_UPDATE_CHECK`, non-TTY stderr; output to stderr only; never changes the exit code.
- Sanitize control characters in terminal output (prevent terminal injection via container names, etc.).
- Kubernetes access is read-only (get/list).
- Never contact external services to learn the host's public IP; verify hints (`Finding.Verify`, terminal only, not in JSON/SARIF) use bind addresses, LoadBalancer IPs or interface addresses (`env.Addrs`: the public address on the default route's interface from `/proc/net/route`/`ipv6_route`, size-limited, else the first public one; public IPs on loopback and secondary IPs on the same interface are never the target but listed as `VerifyNotes` under the commands), and only a parsed IP address (else `<server-ip>`) reaches a suggested command.
- Kernel module: reads `/proc/sys/kernel/osrelease`, `/boot/vmlinuz-*`, `/var/run/reboot-required(.pkgs)`, `/sys/kernel/livepatch` only; size-limited; no finding from versions it cannot parse (note instead).
- Login summary (`internal/motd`): nothing is scanned at login. `/etc/update-motd.d/60-kusabi` is static (fixed `find`/`cat` paths, no variables, no other commands); `scan --notify` writes `/var/lib/kusabi/motd` and `motd.stale` (0644, atomic, sanitized, accepted/info not counted, only findings at or above the threshold: default medium, `motd install --min-severity` stores it as `motd.min_severity` in `config.json`) only if the script is installed; failures are warnings.
- Accepted risks, `accept add`: the ID is checked against a fresh run of the rule's module; a miss saves nothing and lists the closest IDs of the same rule (edit distance on at most 256 runes). `accept remove` checks for a match before writing and exits 2 without one.
- `install.sh`: `set -euo pipefail`, HTTPS only, detect arch, download latest release, verify sha256, abort without installing on failure, install to `/usr/local/bin`, temp files via `mktemp` + `trap` cleanup.
- CI runs golangci-lint (incl. gosec) and govulncheck; both must be clean.

## Output and errors

- `Finding{Module, Rule, Severity(info|low|medium|high|critical), Title, Risk, Why, Resource, Remediation, Accepted, Summary, Verify}`; `Risk` is the general danger, `Why` the host-specific situation; `Rule` + `Resource` is the finding's ID (used by accept.yaml). `Summary` (Key, Name, Source, Location, FixTopic, Fix) drives the one-line terminal view and is not in JSON/SARIF. `Accepted` is `"accepted": {reason, expires}` in JSON and a SARIF `suppressions` entry (`kind: external`).
- Terminal report (`internal/report/table.go`): grouped by severity, one row per finding, shared module `Notes` and run-level notes (warnings) printed once, short fixes once under "How to fix", info hidden unless `--all`, `--details`/`-v` prints a `Risk`/`Why`/`Fix`/`Verify`/`ID` block per finding (`Verify` only for findings with a probe: `nc` for TCP, `nmap -sU` for UDP), the default view ends with one `nmap -Pn` line per address for open non-info TCP findings (Verify lines and the nmap summary only when stdout is a terminal and not with `--notify`: `Options.HideVerify`), accepted findings in an "Accepted (N)" section (the normal row, then a dim `accepted until <date> · <reason>` line where only the reason is shortened, plus the ID with `--details`), fits the terminal width but never wider than 100 columns. Dim is only for ID lines and secondary lines, never for content such as source/location. The renderer stays generic: no module-specific logic. All colors come from `report.Style` (`internal/report/style.go`), used by every CLI message too; no color for NO_COLOR, TERM=dumb or non-TTY, same layout either way. Layout changes are checked with golden files (`-update` to regenerate).
- Global flags: `--output table|json|sarif` (default colored table, respects `NO_COLOR`), `--fail-on <severity>|none` (default `none`; CI passes `--fail-on high` explicitly), `--docker-socket <path>` (validated; for rootless Docker), `--all`, `--details`/`-v`.
- Exit codes: `0` no issues, `1` findings at/above `--fail-on`, `2` runtime error.

## Discovery

- Docker: official Docker Go SDK over a unix socket only (`/var/run/docker.sock` or `--docker-socket`; `DOCKER_HOST` is ignored). The default socket is skipped silently if absent; an explicit one warns.
- All Docker/Kubernetes HTTP goes through `guardedTransport` (GET/HEAD only, response body size limit).
- Kubeconfigs with exec/auth-provider plugins are rejected with a clear reason (EKS/GKE are out of scope for now).
- Kubernetes: `KUBECONFIG`, `~/.kube/config`, `/etc/rancher/k3s/k3s.yaml`, microk8s config, in that order; skipped if none.
- Non-root: warn (not error) and state which information will be missing.

## Testing

- Table-driven unit tests; fixtures for `/proc` files, fakes for Docker/K8s/firewall. Tests must never require a real daemon.

## Commands

```
make build   # static linux binary ./kusabi
make test    # go test ./...
make test-race # go test -race ./... (needs gcc; CI runs it)
make lint    # golangci-lint run
make vuln    # govulncheck ./...
make run     # go run ./cmd/kusabi
make install # install ./kusabi to $(PREFIX)/bin (default /usr/local), mode 0755; make uninstall
```

## Definition of done

- `make build`, `make test`, `make test-race`, `make lint`, `make vuln` all pass.
- `./kusabi ports` runs without error on a plain Ubuntu host with no Docker/K8s.
- Review the change end-to-end for security and report risks and mitigations.
- Do not commit; list changed files for the maintainer.

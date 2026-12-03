# Contributing

Thanks for helping! Bugs and ideas go to GitHub issues; code goes through pull requests.
Please read [CLAUDE.md](CLAUDE.md) for the project rules (security first, read-only, minimal dependencies).

## Development

```bash
make build      # static linux binary ./kusabi
make test       # unit tests (no Docker or Kubernetes needed)
make test-race  # unit tests with the race detector (CI runs it; needs gcc)
make lint       # golangci-lint, including gosec
make vuln       # govulncheck
sudo make install    # copy ./kusabi to /usr/local/bin/kusabi (mode 0755); PREFIX changes the target
sudo make uninstall  # remove it again
```

With `--details` every finding is printed as a block of `Risk`, `Why`, `Fix`, `Verify` (only
findings with a `Verify` probe) and `ID` lines, wrapped to at most 100 columns. Accepted
findings (`internal/accept`) are applied after the modules ran and listed in their own section;
modules never need to know about them.

Terminal output is checked with golden files. After an intended change to the layout, run
`go test ./internal/modules/ports ./internal/modules/kernel ./internal/motd -run 'TestGolden|TestScript|TestSummary|TestStale' -update`
and review the diff in `testdata/`.

`make test-race` (`go test -race ./...`, also run in CI) needs cgo and a C compiler
(`sudo apt install gcc`). Without one, use the Go image:
`docker run --rm -v "$PWD:/src:ro" -w /src golang:1.27 make test-race`.

Commands that change the system (`setup`, `install-timer`, `notify`, `accept`, `motd`) require root,
print what they will do and ask through `Config.confirmAction` / `Config.prompter` (stdin is read
line by line, so several prompts can share it). Without a terminal they never assume an answer:
the user passes `--yes` or explicit flags. Tests drive them with `Config.StdinIsTerminal` and a
`strings.Reader` as stdin. The only external command is `systemctl` (`internal/timer`, fixed
absolute path, fixed arguments); tests replace it with a fake `timer.Runner`.

Every change goes into [CHANGELOG.md](CHANGELOG.md) under "Unreleased".

## Adding a module

1. Create a package under `internal/modules/<name>/` with a type that implements
   `module.Module` (`Name`, `Description`, `Ready`, `Run`). The name must match
   `^[a-z][a-z0-9-]*$`; it becomes the CLI subcommand. `Ready` returns false while the module
   is a placeholder, so `kusabi scan` skips it.
2. Register it with one line in `internal/modules/modules.go`. The `kusabi <name>`
   command is generated from the registry, and `kusabi scan` (used by the timer) runs it
   automatically.
3. Read the outside world only through `discovery.Env`: `env.FS` for files (`/proc`, `/etc`),
   `env.Docker` and `env.Kubernetes` for daemons (nil when absent). Need something new?
   Add a small interface to `internal/discovery`, never call an SDK from a module.
4. Return a `module.Result`:
   - `Findings`: each with a stable `Rule` such as `<name>/<check>`, a clear `Title`, a
     `Risk` (why this kind of issue is dangerous, 1-2 sentences), a `Why` (what makes it apply
     on this host: firewall state, bind address, ...), an actionable `Remediation` and a
     stable `Resource`. `Rule` and `Resource` together are the finding's ID: users accept a
     finding with them (`kusabi accept add --id`, which checks the ID against a fresh run of
     your module), so do not put changing data (counters, times) in the resource. Do not repeat a sentence across `Risk` and `Why`. Fill `Summary`
     (`Key`, `Name`, `Source`, `Location`, `FixTopic`, `Fix`) for the one-line terminal view;
     keep `Fix` short, it is shown once per topic under "How to fix". Notifications use
     `Name`, `Key` and `Source` for their short form (`[HIGH] Redis 6379/tcp · container cache`). For a network port that
     can be tested from outside, set `Verify` (`report.Probe{Host, Port, Proto}`; `Host` must
     be an IP address, never a name from untrusted data, or empty for `<server-ip>`) and the
     renderer adds the `nc`/`nmap` hints. Never ask an external service for the public IP:
     use `env.Addrs`.
   - `Notes`: context that applies to many findings (for example "no host firewall"), printed
     once instead of repeated in every `Why`.
   - `OK`: the line shown when there is nothing to report, e.g. "No exposed ports found".
   Never style output yourself: the renderer in `internal/report` owns layout and colors
   (`report.Style` is the single palette).
5. Modules must not import each other. Shared code belongs in a common `internal/` package
   (for example `internal/firewall`, `internal/hostfs`).
6. Write table-driven tests with fixtures (`testing/fstest.MapFS`) and fakes; tests must not
   need a real daemon.

## Adding a notifier

Notifiers deliver `kusabi scan --notify` results (Slack today; Telegram, Discord, ... later).
Config storage, deduplication, test messages, `--remove` and `status` are shared, so a
notifier only has to describe its settings and send a message.

1. Create `internal/notify/<name>/` with:
   - a `Provider` implementing `notify.Provider`:
     - `Name()`: lowercase, `^[a-z][a-z0-9-]*$`, not `status`; it becomes `kusabi notify <name>`
       and the key in `/etc/kusabi/config.json`.
     - `Fields()`: the settings to ask for. Mark tokens and URLs `Secret: true`: they are read
       without echo and redacted from every error.
     - `New(settings, client)`: validate strictly (exact host, https only, expected path or
       token format) and return a `notify.Notifier`. Use the given `*http.Client`; it already
       has the timeout, no-redirect and TLS 1.2+ policy.
   - a `Notifier` whose `Send(ctx, report)` renders `notify.Report` (hostname, new and resolved
     findings, or `Test: true`). Sanitize every external string with `report.Sanitize`, escape
     the target's markup so findings cannot mention users or inject links, and cap list lengths
     ("+N more"). Never mention a zero count ("0 new findings"); end with how to see details.
     Errors start with "<name>: " and never contain secrets: `scan --notify` logs them as
     `<name>: failed (<error>)`.
2. Register it with one line in `internal/notify/providers/providers.go`.
3. Tests: table-driven validation tests, a formatting/escaping test and a send test against
   `httptest` (never the real service). Assert that the secret never appears in errors.

Never accept secrets from flags, arguments or environment variables, and never log or print
them, not even partially.

### Rules of thumb

- Never modify the system, never run a shell. If an external binary is unavoidable, use
  `exec.CommandContext` with a fixed absolute path and fixed arguments.
- Treat everything you read as untrusted: limit sizes (`internal/hostfs`), return errors instead
  of panicking. Output is sanitized centrally by `internal/report`.
- Never put secrets (environment variables, tokens, kubeconfig contents) into findings or errors.
- Every network or daemon call takes a `context.Context` and has a timeout.

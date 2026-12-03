package cli

import (
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

const (
	defaultBinaryPath = "/usr/local/bin/kusabi"
	unitDir           = "/etc/systemd/system"
	unitName          = "kusabi"
)

// safeUnitPath keeps the binary path from injecting directives (newlines,
// spaces, specifiers) into the generated unit file.
var safeUnitPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

func newInstallTimerCommand(cfg Config) *cobra.Command {
	return &cobra.Command{
		Use:   "install-timer",
		Short: "Show the systemd service and timer that would run 'kusabi scan' daily (dry run)",
		Long: "Prints the systemd units kusabi would install to run 'kusabi scan --notify' daily.\n" +
			"This is currently a dry run: nothing is written. A future version will install the units after explicit\n" +
			"confirmation and offer to set up notifications through the same flow as 'kusabi notify <service>'.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeTimerPlan(cmd.OutOrStdout(), binaryPath(cfg.Executable))
		},
	}
}

func binaryPath(executable func() (string, error)) string {
	if executable == nil {
		return defaultBinaryPath
	}
	p, err := executable()
	if err != nil {
		return defaultBinaryPath
	}
	p = filepath.Clean(p)
	if !safeUnitPath.MatchString(p) || strings.Contains(p, "..") {
		return defaultBinaryPath
	}
	return p
}

// writeTimerPlan prints the units. Findings reach the user through
// deduplicated notifications, so the unit only fails (exit 2) when the scan
// itself breaks; that is what OnFailure= and monitoring should alert on.
//
// Hardening notes, each needed by a check:
//   - HOME=/root: system services get no $HOME, without it ~/.kube/config is
//     never considered.
//   - ProtectHome=read-only, not "yes": /root/.kube/config must stay readable.
//   - CAP_DAC_READ_SEARCH + CAP_SYS_PTRACE: reading /proc/<pid>/fd of other
//     users' processes (ptrace read access) to name listening processes.
//   - AF_UNIX (Docker socket), AF_INET/AF_INET6 (Kubernetes API, Slack, DNS).
//   - ProtectSystem=strict still allows connecting to the Docker socket and
//     reading /etc (k3s.yaml, UFW rules); StateDirectory= makes
//     /var/lib/kusabi writable for notification state and the login
//     summary (kusabi motd), the only paths the timer writes.
func writeTimerPlan(w io.Writer, bin string) error {
	service := fmt.Sprintf(`[Unit]
Description=kusabimaru periodic server checks
Documentation=https://github.com/ilkerdemirci53/kusabimaru
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
ExecStart=%s scan --notify
Environment=HOME=/root
StateDirectory=kusabi
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
`, bin)

	timer := `[Unit]
Description=Run kusabimaru checks daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
`

	_, err := fmt.Fprintf(w, `# Dry run: nothing has been written to disk.
# kusabi would install the following files and run:
#   systemctl daemon-reload && systemctl enable --now %[1]s.timer

# %[2]s/%[1]s.service
%[3]s
# %[2]s/%[1]s.timer
%[4]s
# Optional: to receive notifications from the timer, run e.g. 'sudo kusabi notify slack'.
`, unitName, unitDir, service, timer)
	return err
}

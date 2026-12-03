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
		Short: "Show the systemd service and timer that would run all checks daily (dry run)",
		Long: "Prints the systemd units kusabi would install to run every module daily.\n" +
			"This is currently a dry run: nothing is written. A future version will install the units after explicit confirmation.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var names []string
			for _, m := range cfg.Registry.All() {
				names = append(names, m.Name())
			}
			return writeTimerPlan(cmd.OutOrStdout(), binaryPath(cfg.Executable), names)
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

func writeTimerPlan(w io.Writer, bin string, modules []string) error {
	var exec strings.Builder
	for _, m := range modules {
		// "-" keeps one module with findings from skipping the rest; systemd
		// still logs every non-zero exit status in the journal.
		fmt.Fprintf(&exec, "ExecStart=-%s %s --output json --fail-on high\n", bin, m)
	}

	service := fmt.Sprintf(`[Unit]
Description=kusabimaru periodic server checks
Documentation=https://github.com/ilkerdemirci53/kusabimaru
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
%sNoNewPrivileges=yes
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
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
`, exec.String())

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
%[4]s`, unitName, unitDir, service, timer)
	return err
}

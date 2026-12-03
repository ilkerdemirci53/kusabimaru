package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/accept"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

func newAcceptCommand(cfg Config, flags *globalFlags) *cobra.Command {
	path := accept.DefaultDir + "/" + accept.FileName
	if cfg.Accepts != nil {
		path = cfg.Accepts.Path()
	}
	cmd := &cobra.Command{
		Use:   "accept",
		Short: "Manage accepted risks (findings you decided to live with until a date)",
		Long: "Accepted risks are stored in " + path + " (mode 0600, root only).\n" +
			"An accepted finding is listed under \"Accepted\" instead of with the open findings, does not count for\n" +
			"--fail-on and is not sent as a notification. When the acceptance expires the finding is reported again.\n" +
			"Run 'kusabi accept add' on a terminal to pick a finding from a list, or copy its ID line from\n" +
			"'kusabi <module> --details' into --id.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newAcceptListCommand(cfg, flags), newAcceptAddCommand(cfg, flags), newAcceptRemoveCommand(cfg))
	return cmd
}

func (cfg Config) acceptStore() (*accept.Store, error) {
	if cfg.Accepts == nil {
		return nil, errors.New("accepted risks are not available")
	}
	return cfg.Accepts, nil
}

func newAcceptListCommand(cfg Config, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show every accepted risk and its status (active, expiring soon, expired, stale)",
		Long: "Shows every accepted risk. To tell which ones are stale (match no finding any more), every module is run\n" +
			"once; nothing is printed from that run.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := cfg.acceptStore()
			if err != nil {
				return err
			}
			if err := requireRoot(cfg, "reads the root-only file "+store.Path()); err != nil {
				return err
			}
			now := cfg.now()
			entries, warnings, err := store.Load(now)
			if err != nil {
				return err
			}
			cfg.warn(warnings...)
			out := cmd.OutOrStdout()
			if len(entries) == 0 {
				_, err := fmt.Fprintf(out, "No accepted risks in %s.\n", store.Path())
				return err
			}

			var ready []module.Module
			for _, m := range cfg.Registry.All() {
				if m.Ready() {
					ready = append(ready, m)
				}
			}
			run, err := collect(cmd.Context(), cfg, flags, ready)
			if err != nil {
				return err
			}
			for _, e := range run.errs {
				cfg.warn(fmt.Sprintf("%v (its acceptances are not checked for staleness)", e))
			}
			var findings []report.Finding
			for _, s := range run.sections {
				findings = append(findings, s.Findings...)
			}
			statuses := accept.Evaluate(entries, findings, func(m string) bool { return run.complete[m] }, now)
			return printAcceptances(out, cfg.style(out), entries, statuses)
		},
	}
}

func printAcceptances(w io.Writer, st report.Style, entries []accept.Entry, statuses []accept.Status) error {
	const statusWidth = 15
	for i, e := range entries {
		label := statuses[i].String()
		pad := fmt.Sprintf("%-*s", statusWidth, label)[len(label):]
		var styled string
		switch statuses[i] {
		case accept.Active:
			styled = st.Good(label)
		case accept.ExpiringSoon, accept.Stale:
			styled = st.Highlight(label)
		default:
			styled = st.Bad(label)
		}
		line := fmt.Sprintf("%s%suntil %s  %s\n%*s%s\n", styled, pad, e.Expires, report.Sanitize(e.ID()), statusWidth, "", report.Sanitize(e.Reason))
		if _, err := io.WriteString(w, line); err != nil {
			return err
		}
	}
	return nil
}

// DefaultAcceptDays is the expiry offered by the interactive "accept add".
const DefaultAcceptDays = 90

const maxClosestIDs = 5

func newAcceptAddCommand(cfg Config, flags *globalFlags) *cobra.Command {
	var id, rule, resource, reason, expires string
	var force bool
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Accept a finding until a date (at most one year ahead)",
		Long: "Run without flags on a terminal to pick one of the open findings from a numbered list.\n" +
			"Otherwise name the finding with --id (copied from the ID line of --details) or --rule and --resource.\n" +
			"kusabi runs the finding's module first and refuses an ID that matches no current finding, showing the\n" +
			"closest ones; --force adds it anyway (e.g. for a container that is not running yet).",
		Example: `  sudo kusabi accept add
  sudo kusabi accept add --id "ports/docker-ufw-bypass · container db 0.0.0.0:5432->5432/tcp" \
    --reason "Only reachable via VPN IP (Hetzner Cloud Firewall)" --expires 2027-06-01`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := cfg.acceptStore()
			if err != nil {
				return err
			}
			if err := requireRoot(cfg, "writes "+store.Path()); err != nil {
				return err
			}
			f := cmd.Flags()
			if !slices.ContainsFunc([]string{"id", "rule", "resource", "reason", "expires", "force"}, f.Changed) {
				if !cfg.stdinIsTerminal() {
					return errors.New("name the finding with --id (or --rule and --resource) and give --reason and --expires;\n" +
						"run it on a terminal without flags to choose from a list")
				}
				return acceptInteractive(cmd.Context(), cfg, flags, store)
			}
			if f.Changed("id") {
				if f.Changed("rule") || f.Changed("resource") {
					return errors.New("--id cannot be combined with --rule or --resource")
				}
				if rule, resource, err = accept.ParseID(id); err != nil {
					return err
				}
			}
			now := cfg.now()
			e, err := accept.Validate(rule, resource, reason, expires, now)
			if err != nil {
				return err
			}
			if e.DaysLeft(now) < 0 {
				return fmt.Errorf("expires %s is in the past", e.Expires)
			}
			if !force {
				if err := checkFindingExists(cmd.Context(), cfg, flags, e); err != nil {
					return err
				}
			}
			return addAcceptance(cfg, store, e, now)
		},
	}
	f := cmd.Flags()
	f.StringVar(&id, "id", "", `ID of the finding as on its ID line: "<rule> · <resource>"`)
	f.StringVar(&rule, "rule", "", "rule of the finding, e.g. ports/docker-ufw-bypass")
	f.StringVar(&resource, "resource", "", "resource of the finding, exactly as on its ID line")
	f.StringVar(&reason, "reason", "", "why the risk is acceptable")
	f.StringVar(&expires, "expires", "", "last day of the acceptance, YYYY-MM-DD (at most one year ahead)")
	f.BoolVar(&force, "force", false, "add it even if no current finding matches")
	return cmd
}

func addAcceptance(cfg Config, store *accept.Store, e accept.Entry, now time.Time) error {
	_, _ = fmt.Fprintf(cfg.Stderr,
		"Adding %s to %s until %s.\n"+
			"Until then the finding is listed under \"Accepted\", does not count for --fail-on and is not notified.\n",
		report.Sanitize(e.ID()), store.Path(), e.Expires)
	if err := store.Add(e, now); err != nil {
		return err
	}
	_, err := fmt.Fprintln(cfg.Stdout, cfg.style(cfg.Stdout).Success("Accepted until "+e.Expires+"."))
	return err
}

// checkFindingExists runs the entry's module and fails, listing the closest
// IDs of the same rule, when no current finding matches.
func checkFindingExists(ctx context.Context, cfg Config, flags *globalFlags, e accept.Entry) error {
	id := report.Sanitize(e.ID())
	m, ok := cfg.Registry.Get(e.Module())
	if !ok {
		return fmt.Errorf("%s matches no finding: there is no module %q; use --force to add it anyway", id, report.Sanitize(e.Module()))
	}
	run, err := collect(ctx, cfg, flags, []module.Module{m})
	if err != nil {
		return fmt.Errorf("cannot check %s: %w; use --force to add it anyway", id, err)
	}
	var same []string
	for _, s := range run.sections {
		for _, f := range s.Findings {
			if f.Rule != e.Rule || slices.Contains(same, f.Resource) {
				continue
			}
			if f.Resource == e.Resource {
				return nil
			}
			same = append(same, f.Resource)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s matches no current finding; nothing was saved.\n", cfg.style(cfg.Stderr).Bad("Error:"), id)
	for _, err := range run.errs {
		fmt.Fprintf(&b, "The %s module failed, so the list may be incomplete: %s\n", m.Name(), report.Sanitize(err.Error()))
	}
	if len(same) > 0 {
		b.WriteString("Closest IDs of the same rule:\n")
		for _, r := range closest(e.Resource, same, maxClosestIDs) {
			fmt.Fprintf(&b, "  %s\n", report.Sanitize(e.Rule+accept.IDSeparator+r))
		}
		b.WriteString("Copy one into --id, or add --force to accept it anyway (e.g. for a container that is not running yet).\n")
	} else {
		fmt.Fprintf(&b, "The %s module reports no %s finding right now. Add --force to accept it anyway\n"+
			"(e.g. for a container that is not running yet).\n", m.Name(), report.Sanitize(e.Rule))
	}
	_, _ = io.WriteString(cfg.Stderr, b.String())
	return &ExitError{Code: ExitFailure}
}

// closest returns at most n candidates, the most similar to s first.
func closest(s string, candidates []string, n int) []string {
	type scored struct {
		text string
		dist int
	}
	list := make([]scored, len(candidates))
	for i, c := range candidates {
		list[i] = scored{c, editDistance(s, c)}
	}
	slices.SortStableFunc(list, func(a, b scored) int { return cmp.Compare(a.dist, b.dist) })
	out := make([]string, 0, min(n, len(list)))
	for _, x := range list[:min(n, len(list))] {
		out = append(out, x.text)
	}
	return out
}

// editDistance is the Levenshtein distance in runes of the first 256 runes,
// which bounds the cost for long, untrusted resources.
func editDistance(a, b string) int {
	const limit = 256
	ra, rb := []rune(a), []rune(b)
	ra, rb = ra[:min(len(ra), limit)], rb[:min(len(rb), limit)]
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

// acceptInteractive lists the open findings, lets the user pick one by
// number, asks for reason and expiry and saves after a confirmation.
func acceptInteractive(ctx context.Context, cfg Config, flags *globalFlags, store *accept.Store) error {
	var ready []module.Module
	for _, m := range cfg.Registry.All() {
		if m.Ready() {
			ready = append(ready, m)
		}
	}
	run, err := collect(ctx, cfg, flags, ready)
	if err != nil {
		return err
	}
	for _, e := range run.errs {
		cfg.warn(e.Error())
	}
	cfg.applyAcceptances(run.sections, run.complete)
	var open []report.Finding
	seen := map[string]bool{}
	for _, s := range run.sections {
		for _, f := range s.Findings {
			id := f.Rule + accept.IDSeparator + f.Resource
			if f.Accepted != nil || f.Resource == "" || seen[id] {
				continue
			}
			seen[id] = true
			open = append(open, f)
		}
	}
	out := cfg.Stdout
	if len(open) == 0 {
		_, err := fmt.Fprintln(out, "No open findings to accept.")
		return err
	}
	report.Sort(open)
	st := cfg.style(out)
	var list strings.Builder
	for i, f := range open {
		fmt.Fprintf(&list, "%3d  %s  %s\n     %s\n", i+1,
			st.Severity(f.Severity, fmt.Sprintf("%-8s", strings.ToUpper(f.Severity.String()))),
			report.Sanitize(findingText(f)), st.Dim(report.Sanitize(f.Rule+accept.IDSeparator+f.Resource)))
	}
	if _, err := io.WriteString(out, list.String()); err != nil {
		return err
	}

	p := cfg.prompter()
	var chosen report.Finding
	for attempt := 0; ; attempt++ {
		answer, err := p.ask(fmt.Sprintf("Finding to accept (1-%d)", len(open)), "")
		if err != nil {
			return err
		}
		n, convErr := strconv.Atoi(answer)
		if convErr == nil && n >= 1 && n <= len(open) {
			chosen = open[n-1]
			break
		}
		if attempt == 2 {
			return errors.New("no valid finding number entered; nothing was saved")
		}
		_, _ = fmt.Fprintf(cfg.Stderr, "Enter a number from 1 to %d.\n", len(open))
	}
	now := cfg.now()
	reason, err := p.ask("Reason (why the risk is acceptable)", "")
	if err != nil {
		return err
	}
	if reason == "" {
		return errors.New("reason is required; nothing was saved")
	}
	expires, err := p.ask("Expires (YYYY-MM-DD, at most one year ahead)", now.AddDate(0, 0, DefaultAcceptDays).Format(time.DateOnly))
	if err != nil {
		return err
	}
	e, err := accept.Validate(chosen.Rule, chosen.Resource, reason, expires, now)
	if err != nil {
		return err
	}
	if e.DaysLeft(now) < 0 {
		return fmt.Errorf("expires %s is in the past", e.Expires)
	}
	_, _ = fmt.Fprintf(cfg.Stderr, "\nAccept   %s\nUntil    %s\nReason   %s\n",
		report.Sanitize(e.ID()), e.Expires, report.Sanitize(e.Reason))
	ok, err := p.confirm("Save to "+store.Path()+"?", false)
	if err != nil {
		return err
	}
	if !ok {
		_, err := fmt.Fprintln(out, "Nothing changed.")
		return err
	}
	return addAcceptance(cfg, store, e, now)
}

// findingText is the one-line form of a finding in lists.
func findingText(f report.Finding) string {
	s := f.Summary
	var parts []string
	for _, p := range []string{s.Name, s.Source, s.Location} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	text := strings.Join(parts, " · ")
	if text == "" {
		text = f.Title
	}
	if s.Key != "" {
		text = s.Key + "  " + text
	}
	return text
}

func newAcceptRemoveCommand(cfg Config) *cobra.Command {
	var id, rule, resource string
	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove an accepted risk",
		Example: `  sudo kusabi accept remove --id "ports/docker-ufw-bypass · container db 0.0.0.0:5432->5432/tcp"
  sudo kusabi accept remove --rule ports/docker-ufw-bypass --resource "container db 0.0.0.0:5432->5432/tcp"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := cfg.acceptStore()
			if err != nil {
				return err
			}
			f := cmd.Flags()
			if f.Changed("id") {
				if f.Changed("rule") || f.Changed("resource") {
					return errors.New("--id cannot be combined with --rule or --resource")
				}
				if rule, resource, err = accept.ParseID(id); err != nil {
					return err
				}
			}
			if rule == "" || resource == "" {
				return errors.New("name the accepted finding with --id or with --rule and --resource")
			}
			if err := requireRoot(cfg, "writes "+store.Path()); err != nil {
				return err
			}
			idText := report.Sanitize(rule + accept.IDSeparator + resource)
			noMatch := func() error {
				_, _ = fmt.Fprintf(cfg.Stderr, "No accepted risk matches %s.\n", idText)
				return &ExitError{Code: ExitFailure}
			}
			found, err := store.Has(rule, resource)
			if err != nil {
				return err
			}
			if !found {
				return noMatch()
			}
			removed, err := store.Remove(rule, resource)
			if err != nil {
				return err
			}
			if !removed {
				return noMatch()
			}
			out := cmd.OutOrStdout()
			_, err = fmt.Fprintln(out, cfg.style(out).Success("Removed "+idText+" from "+store.Path()+";")+" the finding is reported again.")
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&id, "id", "", `ID of the accepted finding: "<rule> · <resource>"`)
	f.StringVar(&rule, "rule", "", "rule of the accepted finding")
	f.StringVar(&resource, "resource", "", "resource of the accepted finding")
	return cmd
}

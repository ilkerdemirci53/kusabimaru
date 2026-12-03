package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const maxLineBytes = 4096

var errLineTooLong = errors.New("input line is too long")

// readLine reads one line without buffering beyond its newline, so several
// prompts (and the notifier setup) can share one stdin.
func readLine(in io.Reader, limit int) (string, error) {
	var b []byte
	var c [1]byte
	for {
		n, err := in.Read(c[:])
		if n == 1 {
			if c[0] == '\n' {
				return strings.TrimSuffix(string(b), "\r"), nil
			}
			if len(b) >= limit {
				return "", errLineTooLong
			}
			b = append(b, c[0])
			continue
		}
		if errors.Is(err, io.EOF) && len(b) > 0 {
			return string(b), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// stdinIsTerminal reports whether prompts can be answered interactively.
func (cfg Config) stdinIsTerminal() bool {
	if cfg.StdinIsTerminal != nil {
		return cfg.StdinIsTerminal()
	}
	f, ok := cfg.Stdin.(*os.File)
	// #nosec G115 -- file descriptors fit in an int.
	return ok && term.IsTerminal(int(f.Fd()))
}

// prompter asks questions on out and reads the answers from in.
type prompter struct {
	in  io.Reader
	out io.Writer
}

func (cfg Config) prompter() prompter { return prompter{in: cfg.Stdin, out: cfg.Stderr} }

// ask returns the trimmed answer, or def when the answer is empty.
func (p prompter) ask(question, def string) (string, error) {
	if def != "" {
		question += " [" + def + "]"
	}
	_, _ = fmt.Fprintf(p.out, "%s: ", question)
	line, err := readLine(p.in, maxLineBytes)
	if errors.Is(err, io.EOF) {
		_, _ = fmt.Fprintln(p.out)
		return "", errors.New("no answer (end of input)")
	}
	if err != nil {
		return "", err
	}
	if line = strings.TrimSpace(line); line == "" {
		return def, nil
	}
	return line, nil
}

// confirm asks a yes/no question; an empty answer is def.
func (p prompter) confirm(question string, def bool) (bool, error) {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for range 3 {
		_, _ = fmt.Fprintf(p.out, "%s %s ", question, hint)
		line, err := readLine(p.in, maxLineBytes)
		if errors.Is(err, io.EOF) {
			_, _ = fmt.Fprintln(p.out)
			return false, errors.New("no answer (end of input)")
		}
		if err != nil {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		_, _ = fmt.Fprintln(p.out, "Please answer y or n.")
	}
	return false, errors.New("no valid answer")
}

// confirmAction asks before a change. Without a terminal the change needs
// --yes: a script must not change the system on an assumed answer.
func (cfg Config) confirmAction(question string, yes bool) (bool, error) {
	if yes {
		return true, nil
	}
	if !cfg.stdinIsTerminal() {
		return false, errors.New("stdin is not a terminal: pass --yes to confirm")
	}
	return cfg.prompter().confirm(report.Sanitize(question), false)
}

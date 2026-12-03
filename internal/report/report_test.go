package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func sampleFindings() []Finding {
	return []Finding{
		{Module: "ports", Rule: "ports/host-listener", Severity: SeverityMedium, Title: "sshd listens on 22/tcp", Resource: "host 0.0.0.0:22", Remediation: "bind to localhost"},
		{Module: "ports", Rule: "ports/docker-ufw-bypass", Severity: SeverityHigh, Title: "Docker exposes 8080/tcp", Resource: "container \x1b[31mevil\x1b[0m\n", Detail: "x"},
		{Module: "eol", Rule: "eol/not-implemented", Severity: SeverityInfo, Title: "not implemented"},
	}
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		in      string
		want    Severity
		wantErr bool
	}{
		{"info", SeverityInfo, false},
		{"LOW", SeverityLow, false},
		{"medium", SeverityMedium, false},
		{"High", SeverityHigh, false},
		{"critical", SeverityCritical, false},
		{"none", 0, true},
		{"", 0, true},
	}
	for _, tt := range tests {
		got, err := ParseSeverity(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("ParseSeverity(%q) = %v, %v", tt.in, got, err)
		}
	}
}

func TestSortAndThreshold(t *testing.T) {
	f := sampleFindings()
	Sort(f)
	if f[0].Severity != SeverityHigh || f[2].Severity != SeverityInfo {
		t.Fatalf("unexpected order: %v", f)
	}
	tests := []struct {
		min  Severity
		want bool
	}{
		{SeverityInfo, true}, {SeverityHigh, true}, {SeverityCritical, false},
	}
	for _, tt := range tests {
		if got := AnyAtLeast(f, tt.min); got != tt.want {
			t.Errorf("AnyAtLeast(%v) = %v", tt.min, got)
		}
	}
}

func TestSanitize(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"plain", "nginx:1.27", "nginx:1.27"},
		{"ansi escape", "\x1b[2J\x1b]0;pwned\x07name", "[2J]0;pwnedname"},
		{"newlines", "a\nb\r\tc", "a b  c"},
		{"c1 control", "a\u009bb", "ab"},
		{"bidi override", "user\u202Etxt.exe", "usertxt.exe"},
		{"zero width", "a\u200bb", "ab"},
		{"unicode kept", "kusabi 楔", "kusabi 楔"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Sanitize(tt.in); got != tt.want {
				t.Fatalf("Sanitize(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
	long := Sanitize(strings.Repeat("a", MaxFieldRunes*2))
	if got := len([]rune(long)); got != MaxFieldRunes+1 {
		t.Fatalf("truncated length = %d", got)
	}
}

func TestRenderNeverEmitsControlCharacters(t *testing.T) {
	for _, format := range Formats {
		t.Run(string(format), func(t *testing.T) {
			var buf bytes.Buffer
			if err := Render(&buf, format, sampleFindings(), Options{ToolVersion: "test"}); err != nil {
				t.Fatal(err)
			}
			out := buf.String()
			if strings.ContainsRune(out, '\x1b') || strings.Contains(out, `\u001b`) {
				t.Fatalf("%s output contains an escape sequence:\n%s", format, out)
			}
		})
	}
}

func TestRenderTableColor(t *testing.T) {
	var plain, color bytes.Buffer
	if err := Render(&plain, FormatTable, sampleFindings(), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := Render(&color, FormatTable, sampleFindings(), Options{Color: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(color.String(), "\x1b[31mHIGH") {
		t.Fatal("expected colored severity")
	}
	for _, want := range []string{"SEVERITY", "HIGH", "3 findings: 1 high, 1 medium, 1 info", "fix: bind to localhost"} {
		if !strings.Contains(plain.String(), want) {
			t.Errorf("table output missing %q:\n%s", want, plain.String())
		}
	}
}

func TestRenderTableEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, FormatTable, nil, Options{}); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "No findings.\n" {
		t.Fatalf("got %q", buf.String())
	}
}

func TestRenderJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, FormatJSON, nil, Options{ToolVersion: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Tool     string    `json:"tool"`
		Version  string    `json:"version"`
		Findings []Finding `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Tool != "kusabi" || got.Version != "1.2.3" || got.Findings == nil {
		t.Fatalf("unexpected JSON: %s", buf.String())
	}

	buf.Reset()
	if err := Render(&buf, FormatJSON, sampleFindings(), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 3 || got.Findings[1].Severity != SeverityHigh {
		t.Fatalf("round trip failed: %+v", got.Findings)
	}
}

func TestRenderSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, FormatSARIF, sampleFindings(), Options{ToolVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("bad envelope: %s", buf.String())
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != 3 || len(run.Results) != 3 {
		t.Fatalf("rules=%d results=%d", len(run.Tool.Driver.Rules), len(run.Results))
	}
	levels := map[string]string{}
	for _, r := range run.Results {
		levels[r.RuleID] = r.Level
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex mismatch for %s", r.RuleID)
		}
		if r.PartialFingerprints["kusabi/v1"] == "" {
			t.Errorf("missing fingerprint for %s", r.RuleID)
		}
	}
	want := map[string]string{"ports/docker-ufw-bypass": "error", "ports/host-listener": "warning", "eol/not-implemented": "note"}
	for id, lvl := range want {
		if levels[id] != lvl {
			t.Errorf("level for %s = %q, want %q", id, levels[id], lvl)
		}
	}
}

func TestRenderRejectsInvalidInput(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, Format("xml"), nil, Options{}); err == nil {
		t.Error("expected error for unknown format")
	}
	if err := Render(&buf, FormatTable, []Finding{{Severity: Severity(42)}}, Options{}); err == nil {
		t.Error("expected error for invalid severity")
	}
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error("expected error from ParseFormat")
	}
}

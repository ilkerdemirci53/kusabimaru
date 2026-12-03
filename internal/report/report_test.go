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
		{Module: "ports", Rule: "ports/docker-ufw-bypass", Severity: SeverityHigh, Title: "Docker exposes 8080/tcp", Resource: "container \x1b[31mevil\x1b[0m\n", Why: "x"},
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

func sampleReport() Report {
	return Report{Command: "test", Host: "vps1", Sections: []Section{{Module: "ports", Findings: sampleFindings()}}}
}

func TestRenderNeverEmitsControlCharacters(t *testing.T) {
	for _, format := range Formats {
		t.Run(string(format), func(t *testing.T) {
			var buf bytes.Buffer
			r := sampleReport()
			r.Notes = []string{"note \x1b]8;;evil\x07"}
			r.Sections[0].Findings[0].Summary = Summary{Key: "22/tcp", Name: "SSH\x1b[2J", Source: "sshd\r", Location: "all" + string(rune(0x202e)) + "interfaces"}
			if err := Render(&buf, format, r, Options{ToolVersion: "test", ShowAll: true, Details: true}); err != nil {
				t.Fatal(err)
			}
			out := buf.String()
			if strings.ContainsRune(out, '\x1b') || strings.Contains(out, `\u001b`) || strings.ContainsRune(out, rune(0x202e)) || strings.ContainsRune(out, '\r') {
				t.Fatalf("%s output contains a control character:\n%q", format, out)
			}
		})
	}
}

func TestRenderJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, FormatJSON, Report{}, Options{ToolVersion: "1.2.3"}); err != nil {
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
	r := sampleReport()
	r.Notes = []string{"terminal only"}
	r.Sections[0].Findings[0].Summary = Summary{Key: "22/tcp", Fix: "terminal only"}
	if err := Render(&buf, FormatJSON, r, Options{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "terminal only") || strings.Contains(buf.String(), "Summary") {
		t.Fatalf("summary or notes leaked into JSON: %s", buf.String())
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 3 || got.Findings[0].Severity != SeverityHigh {
		t.Fatalf("round trip failed: %+v", got.Findings)
	}
}

func TestRenderSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, FormatSARIF, sampleReport(), Options{ToolVersion: "1.0.0"}); err != nil {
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
	if err := Render(&buf, Format("xml"), Report{}, Options{}); err == nil {
		t.Error("expected error for unknown format")
	}
	bad := Report{Sections: []Section{{Findings: []Finding{{Severity: Severity(42)}}}}}
	if err := Render(&buf, FormatTable, bad, Options{}); err == nil {
		t.Error("expected error for invalid severity")
	}
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error("expected error from ParseFormat")
	}
}

func acceptedReport() Report {
	r := sampleReport()
	r.Sections[0].Findings[1].Accepted = &Acceptance{Reason: "VPN only", Expires: "2027-06-01"}
	return r
}

func TestAcceptedFindingsDoNotFail(t *testing.T) {
	r := acceptedReport()
	if AnyAtLeast(r.Findings(), SeverityHigh) {
		t.Error("an accepted high finding must not reach --fail-on high")
	}
	if !AnyAtLeast(r.Findings(), SeverityMedium) {
		t.Error("open medium finding must still count")
	}
}

func TestAcceptedInMachineOutput(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, FormatJSON, acceptedReport(), Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"accepted": {
        "reason": "VPN only",
        "expires": "2027-06-01"
      }`) {
		t.Errorf("JSON lacks the acceptance:\n%s", buf.String())
	}
	if strings.Count(buf.String(), `"accepted"`) != 1 {
		t.Errorf("only accepted findings carry the field:\n%s", buf.String())
	}

	buf.Reset()
	if err := Render(&buf, FormatSARIF, acceptedReport(), Options{}); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	var suppressed int
	for _, res := range log.Runs[0].Results {
		if len(res.Suppressions) == 0 {
			continue
		}
		suppressed++
		s := res.Suppressions[0]
		if res.RuleID != "ports/docker-ufw-bypass" || s.Kind != "external" || s.Status != "accepted" || !strings.Contains(s.Justification, "VPN only") {
			t.Errorf("suppression = %+v on %s", s, res.RuleID)
		}
	}
	if suppressed != 1 {
		t.Errorf("suppressed results = %d, want 1", suppressed)
	}
}

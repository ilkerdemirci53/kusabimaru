package module

import (
	"context"
	"testing"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

type stub string

func (s stub) Name() string        { return string(s) }
func (s stub) Description() string { return "stub" }
func (s stub) Ready() bool         { return true }
func (s stub) Run(context.Context, *discovery.Env) (Result, error) {
	return Result{}, nil
}

func TestNewRegistry(t *testing.T) {
	tests := []struct {
		name    string
		mods    []Module
		wantErr bool
	}{
		{name: "valid", mods: []Module{stub("ports"), stub("eol"), stub("tls-certs")}},
		{name: "duplicate", mods: []Module{stub("ports"), stub("ports")}, wantErr: true},
		{name: "reserved", mods: []Module{stub("version")}, wantErr: true},
		{name: "uppercase", mods: []Module{stub("Ports")}, wantErr: true},
		{name: "shell metacharacters", mods: []Module{stub("ports;rm")}, wantErr: true},
		{name: "empty", mods: []Module{stub("")}, wantErr: true},
		{name: "nil", mods: []Module{nil}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := NewRegistry(tt.mods...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if len(r.All()) != len(tt.mods) {
				t.Fatalf("All() = %d modules", len(r.All()))
			}
			if _, ok := r.Get(tt.mods[0].Name()); !ok {
				t.Fatal("Get failed")
			}
		})
	}
}

func TestNotImplemented(t *testing.T) {
	f := NotImplemented("eol")
	if f.Module != "eol" || f.Severity != report.SeverityInfo || f.Rule != "eol/not-implemented" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}

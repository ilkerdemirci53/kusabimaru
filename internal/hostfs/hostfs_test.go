package hostfs

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func TestReadFile(t *testing.T) {
	fsys := fstest.MapFS{"small": {Data: []byte("hello")}, "big": {Data: []byte(strings.Repeat("x", 100))}}
	tests := []struct {
		name    string
		file    string
		limit   int64
		want    string
		wantErr error
	}{
		{name: "within limit", file: "small", limit: 5, want: "hello"},
		{name: "over limit", file: "big", limit: 99, wantErr: ErrTooLarge},
		{name: "missing", file: "nope", limit: 10, wantErr: fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadFile(fsys, tt.file, tt.limit)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if string(got) != tt.want {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestScanLines(t *testing.T) {
	fsys := fstest.MapFS{
		"three": {Data: []byte("a\nb\nc\n")},
		"long":  {Data: []byte(strings.Repeat("x", MaxLineBytes+1))},
	}
	var lines []string
	if err := ScanLines(fsys, "three", 3, func(l string) error { lines = append(lines, l); return nil }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(lines, ",") != "a,b,c" {
		t.Fatalf("lines = %v", lines)
	}
	if err := ScanLines(fsys, "three", 2, func(string) error { return nil }); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	if err := ScanLines(fsys, "long", 10, func(string) error { return nil }); err == nil {
		t.Fatal("expected error for overlong line")
	}
	errStop := errors.New("stop")
	if err := ScanLines(fsys, "three", 3, func(string) error { return errStop }); !errors.Is(err, errStop) {
		t.Fatalf("callback error not propagated: %v", err)
	}
}

// Package hostfs reads host files through an fs.FS with size limits, treating
// their content as untrusted.
package hostfs

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
)

// MaxLineBytes is the longest line ScanLines accepts.
const MaxLineBytes = 64 * 1024

// ErrTooLarge is returned when a file exceeds the caller's limit.
var ErrTooLarge = errors.New("file exceeds size limit")

// ReadFile reads name from fsys, failing with ErrTooLarge if it is larger
// than limit bytes.
func ReadFile(fsys fs.FS, name string, limit int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("read %s: %w (%d bytes)", name, ErrTooLarge, limit)
	}
	return data, nil
}

// ScanLines calls fn for every line of name. It fails if the file has more
// than maxLines lines or a line longer than MaxLineBytes.
func ScanLines(fsys fs.FS, name string, maxLines int, fn func(line string) error) error {
	f, err := fsys.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), MaxLineBytes)
	n := 0
	for sc.Scan() {
		n++
		if n > maxLines {
			return fmt.Errorf("read %s: %w (%d lines)", name, ErrTooLarge, maxLines)
		}
		if err := fn(sc.Text()); err != nil {
			return fmt.Errorf("%s:%d: %w", name, n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	return nil
}

// Package securefile reads and writes small root-owned files that kusabi
// trusts (notifier secrets, accepted risks). A file is only trusted if it and
// its directory belong to the expected owner and nobody else can read or
// write them; symlinks are refused.
package securefile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrInsecure means a file or directory could be read or modified by someone
// other than its owner, so it is not trusted.
var ErrInsecure = errors.New("insecure file permissions")

// Dir is a directory of trusted files: the directory must be 0700 and the
// files 0600, all owned by OwnerUID.
type Dir struct {
	Path     string
	OwnerUID int64
}

// ReadFile returns the content of name, at most limit bytes.
func (d Dir) ReadFile(name string, limit int64) ([]byte, error) {
	if err := d.checkDir(); err != nil {
		return nil, err
	}
	path := filepath.Join(d.Path, name)
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err := d.checkSecure(path, fi, 0o600); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

func (d Dir) checkDir() error {
	fi, err := os.Lstat(d.Path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", d.Path)
	}
	return d.checkSecure(d.Path, fi, 0o700)
}

// checkSecure rejects files writable or readable by group/others and files
// not owned by the expected user. want is only used in the error message.
func (d Dir) checkSecure(path string, fi fs.FileInfo, want fs.FileMode) error {
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o, want %04o (fix with: chmod %o %s)", ErrInsecure, path, perm, want, want, path)
	}
	uid, ok := ownerUID(fi)
	if !ok {
		return fmt.Errorf("%w: cannot determine the owner of %s", ErrInsecure, path)
	}
	if uid != d.OwnerUID {
		return fmt.Errorf("%w: %s is owned by uid %d, want %d", ErrInsecure, path, uid, d.OwnerUID)
	}
	return nil
}

// WriteFile replaces name atomically with a 0600 file. The directory is
// created 0700 if missing.
func (d Dir) WriteFile(name string, data []byte) error {
	return d.WriteFileMode(name, data, 0o600)
}

// WriteFileMode is WriteFile for files others may read, such as the login
// summary (0644). Group and other write bits are refused.
func (d Dir) WriteFileMode(name string, data []byte, perm fs.FileMode) error {
	if err := os.MkdirAll(d.Path, 0o700); err != nil {
		return err
	}
	if _, err := d.ownedDir(); err != nil {
		return err
	}
	// #nosec G302 -- a directory needs the execute bit; 0700 is owner-only.
	if err := os.Chmod(d.Path, 0o700); err != nil {
		return err
	}
	return d.writeAtomic(name, data, perm)
}

// WriteAtomic writes name into an existing directory without changing the
// directory's mode, e.g. a script in /etc/update-motd.d (0755). The
// directory must be owned by OwnerUID and not writable by anyone else.
func (d Dir) WriteAtomic(name string, data []byte, perm fs.FileMode) error {
	fi, err := d.ownedDir()
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by group or others", ErrInsecure, d.Path)
	}
	return d.writeAtomic(name, data, perm)
}

// Owner returns the uid owning fi; ok is false where it cannot be known.
func Owner(fi fs.FileInfo) (uid int64, ok bool) { return ownerUID(fi) }

func (d Dir) ownedDir() (fs.FileInfo, error) {
	fi, err := os.Lstat(d.Path)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", d.Path)
	}
	if uid, ok := ownerUID(fi); !ok || uid != d.OwnerUID {
		return nil, fmt.Errorf("%w: %s is not owned by uid %d", ErrInsecure, d.Path, d.OwnerUID)
	}
	return fi, nil
}

// writeAtomic syncs a temp file in the same directory and renames it over
// the target, so readers never see a partial file.
func (d Dir) writeAtomic(name string, data []byte, perm fs.FileMode) (err error) {
	if name != filepath.Base(name) || name == "." || name == ".." {
		return fmt.Errorf("invalid file name %q", name)
	}
	if perm&^0o755 != 0 {
		return fmt.Errorf("refusing file mode %04o", perm)
	}
	tmp, err := os.CreateTemp(d.Path, "."+name+".*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(d.Path, name)); err != nil {
		return err
	}
	return syncDir(d.Path)
}

func syncDir(dir string) error {
	f, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Sync()
}

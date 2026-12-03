//go:build unix

package securefile

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func ownerUID(fi fs.FileInfo) (int64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int64(st.Uid), true
}

// openNoFollow refuses symlinks so the secret file cannot be swapped for a
// link to somewhere else.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

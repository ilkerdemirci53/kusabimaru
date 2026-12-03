package ports

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/hostfs"
)

const (
	maxProcesses    = 1 << 17
	maxFDsPerProc   = 1 << 16
	maxFDLookups    = 1 << 20 // across all processes, bounds the total work
	maxCommBytes    = 64
	socketLinkStart = "socket:["
)

// processNames maps socket inodes to the name of a process holding them by
// walking /proc/<pid>/fd. Without root only the caller's own processes are
// visible; unreadable entries are skipped silently.
func processNames(ctx context.Context, fsys fs.FS, wanted map[uint64]bool) map[uint64]string {
	names := map[uint64]string{}
	if len(wanted) == 0 {
		return names
	}
	entries, err := readDirLimited(fsys, "proc", maxProcesses+1024)
	if err != nil {
		return names
	}

	seen, budget := 0, maxFDLookups
	for _, e := range entries {
		if ctx.Err() != nil || len(names) == len(wanted) || seen >= maxProcesses || budget <= 0 {
			break
		}
		if _, err := strconv.ParseUint(e.Name(), 10, 32); err != nil || !e.IsDir() {
			continue
		}
		seen++
		pidDir := path.Join("proc", e.Name())
		inodes := socketInodes(fsys, pidDir, wanted, &budget)
		if len(inodes) == 0 {
			continue
		}
		comm := processComm(fsys, pidDir)
		for _, ino := range inodes {
			if _, done := names[ino]; !done {
				names[ino] = comm
			}
		}
	}
	return names
}

func socketInodes(fsys fs.FS, pidDir string, wanted map[uint64]bool, budget *int) []uint64 {
	fdDir := path.Join(pidDir, "fd")
	fds, err := readDirLimited(fsys, fdDir, min(maxFDsPerProc, *budget))
	if err != nil {
		return nil
	}
	var out []uint64
	for _, fd := range fds {
		*budget--
		target, err := fs.ReadLink(fsys, path.Join(fdDir, fd.Name()))
		if err != nil {
			continue
		}
		ino, ok := parseSocketLink(target)
		if ok && wanted[ino] {
			out = append(out, ino)
		}
	}
	return out
}

// readDirLimited reads at most n entries so a process with millions of open
// files cannot exhaust memory.
func readDirLimited(fsys fs.FS, dir string, n int) ([]fs.DirEntry, error) {
	f, err := fsys.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	rd, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: dir, Err: fs.ErrInvalid}
	}
	entries, err := rd.ReadDir(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return entries, nil
}

// parseSocketLink extracts the inode from a "socket:[12345]" fd link.
func parseSocketLink(target string) (uint64, bool) {
	rest, ok := strings.CutPrefix(target, socketLinkStart)
	if !ok {
		return 0, false
	}
	num, ok := strings.CutSuffix(rest, "]")
	if !ok {
		return 0, false
	}
	ino, err := strconv.ParseUint(num, 10, 64)
	if err != nil {
		return 0, false
	}
	return ino, true
}

func processComm(fsys fs.FS, pidDir string) string {
	data, err := hostfs.ReadFile(fsys, path.Join(pidDir, "comm"), maxCommBytes)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

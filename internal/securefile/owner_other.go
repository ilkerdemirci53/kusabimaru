//go:build !unix

package securefile

import (
	"errors"
	"io/fs"
	"os"
)

func ownerUID(fs.FileInfo) (int64, bool) { return 0, false }

func openNoFollow(string) (*os.File, error) {
	return nil, errors.New("secure files are only supported on Linux")
}

//go:build !unix

package notify

import (
	"errors"
	"io/fs"
	"os"
)

func ownerUID(fs.FileInfo) (int64, bool) { return 0, false }

func openNoFollow(string) (*os.File, error) {
	return nil, errors.New("notifications are only supported on Linux")
}

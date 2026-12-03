package discovery

import (
	"errors"
	"fmt"
	"io"
	"net/http"
)

// ErrResponseTooLarge is returned when a daemon response exceeds its limit.
var ErrResponseTooLarge = errors.New("response body exceeds size limit")

// guardedTransport wraps every request kusabi sends to Docker or Kubernetes.
// It is the last line of defence for two guarantees: kusabi only reads
// (GET/HEAD), and no response can make it buffer unbounded data.
type guardedTransport struct {
	next    http.RoundTripper
	maxBody int64
}

func (t guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := requireReadOnly(req.Method); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	resp, err := t.next.RoundTrip(req)
	if err != nil || resp.Body == nil {
		return resp, err
	}
	resp.Body = &limitedBody{rc: resp.Body, limit: t.maxBody}
	return resp, nil
}

func requireReadOnly(method string) error {
	switch method {
	case http.MethodGet, http.MethodHead:
		return nil
	default:
		return fmt.Errorf("refusing %s request: kusabi is read-only", method)
	}
}

// limitedBody fails with ErrResponseTooLarge instead of silently truncating,
// so a cut-off JSON document is never mistaken for a complete one.
type limitedBody struct {
	rc    io.ReadCloser
	limit int64
	read  int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.read > b.limit {
		return 0, fmt.Errorf("%w (%d bytes)", ErrResponseTooLarge, b.limit)
	}
	if room := b.limit - b.read + 1; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := b.rc.Read(p)
	b.read += int64(n)
	if b.read > b.limit {
		return n - int(b.read-b.limit), fmt.Errorf("%w (%d bytes)", ErrResponseTooLarge, b.limit)
	}
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }

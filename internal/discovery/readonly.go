package discovery

import (
	"fmt"
	"net/http"
)

// requireReadOnly is the last line of defence for the read-only guarantee:
// every request to Docker or Kubernetes passes through it.
func requireReadOnly(method string) error {
	switch method {
	case http.MethodGet, http.MethodHead:
		return nil
	default:
		return fmt.Errorf("refusing %s request: kusabi is read-only", method)
	}
}

type readOnlyTransport struct {
	next http.RoundTripper
}

func (t readOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := requireReadOnly(req.Method); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return t.next.RoundTrip(req)
}

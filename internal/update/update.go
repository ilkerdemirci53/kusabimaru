// Package update checks whether a newer kusabi release exists. It only ever
// informs; it never downloads or installs anything.
package update

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// Fixed URLs: nothing from the API response is ever used as a link.
const (
	Repo            = "ilkerdemirci53/kusabimaru"
	LatestURL       = "https://api.github.com/repos/" + Repo + "/releases/latest"
	InstallCommand  = "curl -fsSL https://raw.githubusercontent.com/" + Repo + "/main/install.sh | bash"
	releaseNotesURL = "https://github.com/" + Repo + "/releases/tag/"

	// Interval is the minimum time between two network checks.
	Interval       = 24 * time.Hour
	defaultTimeout = 2 * time.Second
	maxBodyBytes   = 1 << 20
	maxCacheBytes  = 4096
)

var tagPattern = regexp.MustCompile(`^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})$`)

// ReleaseNotesURL returns the release page for a validated tag.
func ReleaseNotesURL(tag string) string { return releaseNotesURL + tag }

// Result is the outcome of a successful check.
type Result struct {
	// Current and Latest are tags such as "v0.1.0".
	Current string
	Latest  string
	Newer   bool
}

// Checker compares the running version with the latest GitHub release.
type Checker struct {
	// Current is the build version ("0.1.0" or "v0.1.0"). Anything that is not
	// a plain release version (e.g. "dev") disables checking.
	Current   string
	CachePath string
	URL       string
	Client    *http.Client
	Timeout   time.Duration
	Now       func() time.Time

	background sync.WaitGroup
}

// NewChecker returns a checker for the real GitHub API caching in cachePath.
func NewChecker(current, cachePath string) *Checker {
	return &Checker{
		Current:   current,
		CachePath: cachePath,
		URL:       LatestURL,
		Timeout:   defaultTimeout,
		Now:       time.Now,
		Client: &http.Client{
			Timeout:       defaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout:   defaultTimeout,
				ResponseHeaderTimeout: defaultTimeout,
			},
		},
	}
}

// Enabled reports whether the running build has a comparable version.
func (c *Checker) Enabled() bool {
	_, ok := parseVersion(c.Current)
	return ok && c.CachePath != ""
}

// Start begins a check without blocking. A fresh cache entry is answered
// immediately; otherwise the network check runs in the background. The
// channel yields at most one Result and is then closed; nothing is sent on
// any failure.
func (c *Checker) Start(ctx context.Context) <-chan Result {
	ch := make(chan Result, 1)
	if !c.Enabled() {
		close(ch)
		return ch
	}
	if entry, ok := c.readCache(); ok && c.fresh(entry) {
		if r, ok := c.result(entry.Latest); ok {
			ch <- r
		}
		close(ch)
		return ch
	}
	c.background.Add(1)
	go func() {
		defer c.background.Done()
		defer close(ch)
		if r, err := c.Check(ctx); err == nil {
			ch <- r
		}
	}()
	return ch
}

// Wait blocks until every background check started by Start has finished,
// including its cache write. Commands never wait (a check must not delay
// them); tests do, so nothing touches the cache after they end.
func (c *Checker) Wait() { c.background.Wait() }

// Check returns the cached result if it is younger than Interval, otherwise
// asks GitHub. Every network attempt, failed or not, is recorded so GitHub is
// contacted at most once per Interval.
func (c *Checker) Check(ctx context.Context) (Result, error) {
	if !c.Enabled() {
		return Result{}, errors.New("update check disabled for this build")
	}
	entry, ok := c.readCache()
	if ok && c.fresh(entry) {
		if r, ok := c.result(entry.Latest); ok {
			return r, nil
		}
		return Result{}, errors.New("no release information")
	}

	latest, fetchErr := c.fetchLatest(ctx)
	next := cacheEntry{CheckedAt: c.Now().UTC(), Latest: latest}
	if fetchErr != nil {
		next.Latest = entry.Latest
	}
	_ = c.writeCache(next)
	if fetchErr != nil {
		return Result{}, fetchErr
	}
	r, ok := c.result(latest)
	if !ok {
		return Result{}, errors.New("invalid release information")
	}
	return r, nil
}

func (c *Checker) fresh(e cacheEntry) bool {
	age := c.Now().Sub(e.CheckedAt)
	return age >= 0 && age < Interval
}

func (c *Checker) result(latest string) (Result, bool) {
	cur, ok1 := parseVersion(c.Current)
	lat, ok2 := parseVersion(latest)
	if !ok1 || !ok2 {
		return Result{}, false
	}
	return Result{Current: cur.String(), Latest: lat.String(), Newer: lat.newerThan(cur)}, true
}

func (c *Checker) fetchLatest(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "kusabi-update-check")

	resp, err := c.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxBodyBytes {
		return "", errors.New("response too large")
	}
	var release struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return "", errors.New("malformed response")
	}
	if !tagPattern.MatchString(release.TagName) {
		return "", errors.New("unexpected tag format")
	}
	return release.TagName, nil
}

type cacheEntry struct {
	CheckedAt time.Time `json:"checked_at"`
	Latest    string    `json:"latest,omitempty"`
}

func (c *Checker) readCache() (cacheEntry, bool) {
	f, err := os.Open(filepath.Clean(c.CachePath))
	if err != nil {
		return cacheEntry{}, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxCacheBytes+1))
	if err != nil || len(data) > maxCacheBytes {
		return cacheEntry{}, false
	}
	var e cacheEntry
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&e) != nil {
		return cacheEntry{}, false
	}
	if e.Latest != "" && !tagPattern.MatchString(e.Latest) {
		e.Latest = ""
	}
	return e, true
}

// writeCache writes atomically with mode 0600 so concurrent runs never read
// a partial file.
func (c *Checker) writeCache(e cacheEntry) (err error) {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	dir := filepath.Dir(c.CachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".update-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.CachePath)
}

type version [3]int

// parseVersion accepts "1.2.3" or "v1.2.3" only; pre-releases, git describe
// output and "dev" are not comparable.
func parseVersion(s string) (version, bool) {
	if len(s) > 0 && s[0] != 'v' {
		s = "v" + s
	}
	m := tagPattern.FindStringSubmatch(s)
	if m == nil {
		return version{}, false
	}
	var v version
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return version{}, false
		}
		v[i] = n
	}
	return v, true
}

func (v version) newerThan(o version) bool {
	for i := range v {
		if v[i] != o[i] {
			return v[i] > o[i]
		}
	}
	return false
}

func (v version) String() string { return fmt.Sprintf("v%d.%d.%d", v[0], v[1], v[2]) }

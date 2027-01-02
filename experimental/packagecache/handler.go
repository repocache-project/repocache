// Package packagecache is an experimental, non-installed HTTPS package route.
// Its input is a frozen fixture inventory, never client-supplied configuration.
package packagecache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	cache "github.com/soulteary/httpcache-kit/v4"
)

const (
	limit  = 2 << 20
	margin = 250 * time.Millisecond
)

var (
	anchor    = time.Now()
	lifetime  = regexp.MustCompile(`^public, max-age=[1-9][0-9]{0,7}$`)
	decimal   = regexp.MustCompile(`^[0-9]{1,8}$`)
	originURL = regexp.MustCompile(`^https://127[.]0[.]0[.]1:[1-9][0-9]{0,4}/repo/$`)
	pathName  = regexp.MustCompile(`^[a-zA-Z0-9_+-][a-zA-Z0-9_.+-]*(/[a-zA-Z0-9_+-][a-zA-Z0-9_.+-]*)*$`)
	digest    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// A single immutable test generation, with exactly one eligible artifact.
// Everything else on the explicit inventory is always fetched directly.
type inventory struct {
	Origin, Repository, Generation, Signer, Package, SHA256 string
	Metadata                                                map[string]string
	Until                                                   time.Time
}
type route struct {
	inventory
	host, prefix, key string
	metadata          map[string]string
	transport         *http.Transport
	shared            *cache.Handler
	*store
	mu              sync.RWMutex
	withdrawn       bool
	metadataChanged bool
}

func newRoute(i inventory, host string, ca *x509.Certificate, poolStore *store) (*route, error) {
	if poolStore == nil || !originURL.MatchString(i.Origin) || !pathName.MatchString(i.Repository) || strings.Contains(i.Repository, "/") ||
		!pathName.MatchString(i.Package) || !digest.MatchString(i.SHA256) || i.Signer == "" || i.Generation == "" || i.Until.IsZero() || ca == nil {
		return nil, fmt.Errorf("invalid inventory")
	}
	m := make(map[string]string)
	for p, hash := range i.Metadata {
		if p == i.Package || !pathName.MatchString(p) || !digest.MatchString(hash) {
			return nil, fmt.Errorf("invalid metadata")
		}
		m[p] = hash
	}
	raw, err := json.Marshal(i)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	s := &route{inventory: i, host: host, prefix: "/__repocache/repos/" + i.Repository + "/", metadata: m,
		key: fmt.Sprintf("/%x", sha256.Sum256(append(raw, ca.Raw...))), store: poolStore,
		transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, DisableCompression: true, MaxResponseHeaderBytes: 16384}}
	s.shared = cache.NewHandlerWithOptions(s.disk, http.HandlerFunc(s.fill), &cache.HandlerOptions{TempDir: s.dir, StagingBudget: s.stage})
	s.shared.Shared = true
	return s, nil
}

func (s *route) withdraw() { s.mu.Lock(); s.withdrawn = true; s.mu.Unlock() }

// Called after the HTTPS server drains its requests.
func (s *route) close() error {
	s.transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.shared.Shutdown(ctx)
}

func fail(w http.ResponseWriter, n int) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(n)
}

func date(h http.Header, name string) (time.Time, bool) {
	d, err := time.Parse(http.TimeFormat, h.Get(name))
	return d, len(h.Values(name)) == 1 && err == nil && d.UTC().Format(http.TimeFormat) == h.Get(name)
}

func eligible(h http.Header, now time.Time) bool {
	d, ok := date(h, "Date")
	if !ok || d.After(now) || len(h.Values("Cache-Control")) != 1 || len(h.Values("Age")) != 1 || !decimal.MatchString(h.Get("Age")) {
		return false
	}
	if len(h.Values("Expires")) == 0 {
		return lifetime.MatchString(h.Get("Cache-Control"))
	}
	end, ok := date(h, "Expires")
	return ok && h.Get("Cache-Control") == "public" && now.Add(margin).Before(end)
}

// Do not forward the caller's authority, routing, credentials or validators
// added by the cache. Only direct requests carry native client conditions.
func (s *route) read(ctx context.Context, method, path string, fields http.Header) (int, http.Header, []byte) {
	trace := &httptrace.ClientTrace{Got1xxResponse: func(int, textproto.MIMEHeader) error { return fmt.Errorf("unexpected 1xx") }}
	ctx, cancel := context.WithTimeout(httptrace.WithClientTrace(ctx, trace), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, s.Origin+path, nil)
	if err != nil {
		return 502, nil, nil
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "RepoCache-fixture/1")
	for k, v := range fields {
		req.Header[k] = v
	}
	res, err := s.transport.RoundTrip(req)
	if err != nil {
		return 502, nil, nil
	}
	defer res.Body.Close()
	h, n := res.Header, res.StatusCode
	if res.Uncompressed || len(res.TransferEncoding) > 0 || len(res.Trailer) > 0 || len(h.Values("Content-Encoding")) > 0 || len(h.Values("Set-Cookie")) > 0 {
		return 502, nil, nil
	}
	if n == 304 && (fields.Get("If-Modified-Since") != "" || fields.Get("If-None-Match") != "") {
		return n, h, nil
	}
	if n != 200 && !(n == 206 && fields.Get("Range") != "" && h.Get("Content-Range") != "") {
		return 502, nil, nil
	}
	if res.ContentLength < 1 || res.ContentLength > limit {
		return 502, nil, nil
	}
	if method == "HEAD" {
		return n, h, nil
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(data)) != res.ContentLength || len(res.Trailer) != 0 || (path == s.Package && n == 200 && !s.intact(data)) {
		return 502, nil, nil
	}
	return n, h, data
}

func (s *route) intact(data []byte) bool { return fmt.Sprintf("%x", sha256.Sum256(data)) == s.SHA256 }

func (s *route) fill(w http.ResponseWriter, r *http.Request) {
	n, h, data := s.read(r.Context(), "GET", s.Package, nil)
	if n != 200 {
		fail(w, 502)
		return
	}
	// RFC 9111 4.2.3: only absence means zero. Preserve the origin Date.
	if len(h.Values("Age")) == 0 {
		h.Set("Age", "0")
	}
	if len(h.Values("Age")) != 1 || !decimal.MatchString(h.Get("Age")) {
		fail(w, 502)
		return
	}
	keep := eligible(h, time.Now())
	for name := range h {
		switch name {
		case "Date", "Age", "Content-Length", "Content-Type", "Cache-Control", "Expires", "Server", "Last-Modified":
		default:
			keep = false
		}
	}
	// No upstream validators enter the store. Expiry requires a full transfer.
	for _, name := range []string{"Date", "Age", "Content-Length", "Cache-Control", "Expires"} {
		if h.Values(name) != nil {
			w.Header()[name] = h.Values(name)
		}
	}
	if !keep {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Del("Expires")
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

type capture struct {
	h       http.Header
	code    int
	data    bytes.Buffer
	invalid bool
}

func (c *capture) Header() http.Header { return c.h }
func (c *capture) WriteHeader(n int) {
	if c.code != 0 {
		c.invalid = true
	}
	c.code = n
}
func (c *capture) Write(p []byte) (int, error) {
	if c.data.Len()+len(p) > limit {
		c.invalid = true
		return 0, fmt.Errorf("oversize")
	}
	return c.data.Write(p)
}

func (s *route) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	path, ok := strings.CutPrefix(r.RequestURI, s.prefix)
	if !ok || r.TLS == nil || r.Host != s.host || r.URL.Path != r.RequestURI || r.Proto != "HTTP/1.1" ||
		(r.Method != "GET" && r.Method != "HEAD") || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		fail(w, 400)
		return
	}
	expected, metadata := s.metadata[path]
	if !metadata && path != s.Package {
		fail(w, 404)
		return
	}
	direct := metadata || r.Method != "GET"
	fields := make(http.Header)
	for name, v := range r.Header {
		if len(v) != 1 || v[0] == "" {
			fail(w, 400)
			return
		}
		switch name {
		case "User-Agent":
		case "Connection":
			if !strings.EqualFold(v[0], "close") && !strings.EqualFold(v[0], "keep-alive") {
				fail(w, 400)
				return
			}
		case "Accept", "Accept-Encoding":
			// Only the canonical representation can use the shared store.
			if name == "Accept" && v[0] != "*/*" || name == "Accept-Encoding" && strings.ContainsAny(v[0], ";*") {
				direct = true
				fields[name] = v
			}
		case "Range", "If-Range", "If-Modified-Since", "If-None-Match", "If-Match", "If-Unmodified-Since", "Cache-Control", "Pragma":
			if name == "Cache-Control" && strings.Contains(strings.ToLower(v[0]), "only-if-cached") {
				fail(w, 504)
				return
			}
			direct = true
			fields[name] = v
		default:
			fail(w, 400)
			return
		}
	}
	// A caller must not be able to retire an inventory by requesting
	// partial metadata that cannot match a complete index.
	if metadata && (fields.Get("Range") != "" || fields.Get("If-Range") != "") {
		fail(w, 400)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		fail(w, 503)
		return
	}
	s.mu.RLock()
	active := !s.withdrawn && (metadata || !s.metadataChanged) && start.Add(margin).Before(s.Until)
	s.mu.RUnlock()
	if !active {
		fail(w, 503)
		return
	}

	var h http.Header
	var data []byte
	var n int
	outcome := "BYPASS"
	if direct || !s.stage.admit() {
		n, h, data = s.read(r.Context(), r.Method, path, fields)
		if n == 502 {
			fail(w, n)
			return
		}
	} else {
		req := r.Clone(r.Context())
		req.URL.Path = s.key
		req.RequestURI = s.key
		req.Header = make(http.Header)
		req.Close = false
		c := &capture{h: make(http.Header)}
		s.shared.ServeHTTP(c, req)
		h, n, data = c.h, c.code, c.data.Bytes()
		if c.invalid || n != 200 || len(data) == 0 || !s.intact(data) {
			fail(w, 502)
			return
		}
		outcome = h.Get(cache.CacheHeader)
		if outcome == "SKIP" || (h.Get("Cache-Control") == "no-store" && outcome != "HIT") {
			outcome = "BYPASS"
		}
		if outcome != "BYPASS" && outcome != "HIT" && outcome != "MISS" {
			fail(w, 502)
			return
		}
	}
	// A changed index cannot establish
	// continuity with this inventory. Before exposing the metadata to the
	// native verifier, drain earlier sends and retire package delivery.
	// A subsequent matching response must not reactivate this generation.
	if metadata && r.Method == "GET" && n == 200 && fmt.Sprintf("%x", sha256.Sum256(data)) != expected {
		s.mu.Lock()
		s.metadataChanged = true
		s.mu.Unlock()
	}
	// No provisional cache bytes or fields have reached the native client.
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	drift := now.Round(0).Sub(anchor.Round(0)) - now.Sub(anchor)
	rc := http.NewResponseController(w)
	if s.withdrawn || (!metadata && s.metadataChanged) || drift.Abs() >= 50*time.Millisecond || !now.Add(margin).Before(s.Until) ||
		r.Context().Err() != nil || rc.SetWriteDeadline(now.Add(margin)) != nil {
		fail(w, 503)
		return
	}
	if outcome == "HIT" {
		maxAge, err := cache.NewResourceBytes(200, nil, h).MaxAge(true)
		seconds, bad := strconv.Atoi(h.Get("Age"))
		// K reports whole seconds. Also charge all time since before lookup.
		age := time.Duration(seconds+1)*time.Second + time.Since(start)
		if !eligible(h, now) || err != nil || bad != nil || age+margin >= maxAge || h.Get("Warning") != "" || h.Get(cache.ProxyDateHeader) == "" {
			fail(w, 503)
			return
		}
		w.Header().Set("Age", strconv.Itoa(int(age/time.Second)))
	} else if decimal.MatchString(h.Get("Age")) {
		w.Header().Set("Age", h.Get("Age"))
	}
	for _, name := range []string{"Date", "Content-Type", "Last-Modified", "ETag", "Content-Range", "Content-Length"} {
		if h.Get(name) != "" {
			w.Header().Set(name, h.Get(name))
		}
	}
	w.Header().Set("X-Outcome", outcome)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(n)
	if rc.Flush() != nil || rc.SetWriteDeadline(time.Now().Add(4*time.Second)) != nil {
		return
	}
	_, _ = w.Write(data)
}

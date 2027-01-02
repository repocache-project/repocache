package packagecache

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const artifact = "signed fixture package"

type sample struct {
	*route
	root, dir string
	client    *http.Client
	calls     atomic.Int32
	down      atomic.Bool
}

func setup(t *testing.T, mode string) *sample {
	t.Helper()
	v := &sample{dir: t.TempDir()}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v.calls.Add(1)
		if v.down.Load() {
			w.WriteHeader(503)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "public, max-age=4")
		h.Set("Content-Type", "application/x-rpm")
		if r.URL.Path == "/repo/index" {
			fmt.Fprint(w, "metadata")
			return
		}
		if r.URL.Path != "/repo/package" {
			w.WriteHeader(404)
			return
		}
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(304)
			return
		}
		switch mode {
		case "old":
			h.Set("Date", time.Now().UTC().Add(-time.Hour).Format(http.TimeFormat))
		case "expires":
			h.Set("Cache-Control", "public")
			h.Set("Expires", time.Now().UTC().Add(4*time.Second).Format(http.TimeFormat))
		case "ambiguous":
			h.Add("Cache-Control", "max-age=120")
		case "conflict":
			h.Set("Expires", time.Now().UTC().Add(time.Hour).Format(http.TimeFormat))
		case "private":
			h.Set("Cache-Control", "private, max-age=60")
		case "vary":
			h.Set("Vary", "User-Agent")
		case "bad-age":
			h.Add("Age", "0")
			h.Add("Age", "1")
		case "aged":
			h.Set("Age", "4")
		case "tamper":
			fmt.Fprint(w, "changed")
			return
		case "truncated":
			h.Set("Content-Length", "400")
		case "partial":
			w.WriteHeader(206)
			return
		case "304":
			w.WriteHeader(304)
			return
		}
		fmt.Fprint(w, artifact)
	}))
	t.Cleanup(upstream.Close)
	front := httptest.NewUnstartedServer(nil)
	i := inventory{Origin: upstream.URL + "/repo/", Repository: "test", Package: "package", Metadata: map[string]string{"index": fmt.Sprintf("%x", sha256.Sum256([]byte("metadata")))}, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(artifact))), Generation: "one", Signer: "key", Until: time.Now().Add(time.Minute)}
	if mode == "inactive" {
		i.Until = time.Now()
	}
	volume, err := openStore(v.dir, fixtureLimits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := volume.disk.Close(); err != nil {
			t.Error(err)
		}
	})
	b := volume.stage
	if mode == "full" {
		b.available = 0
	}
	cert := upstream.Certificate()
	if mode == "wrong-ca" {
		cert = nil
		if _, err := newRoute(i, "host", cert, volume); err == nil {
			t.Fatal("missing CA")
		}
		cert = upstream.Certificate()
		altered := *cert
		altered.Raw = append([]byte(nil), cert.Raw...)
		altered.Raw[0] ^= 1
		cert = &altered
	}
	s, err := newRoute(i, front.Listener.Addr().String(), cert, volume)
	if err != nil {
		t.Fatal(err)
	}
	v.route = s
	front.Config.Handler = s
	front.StartTLS()
	v.client = front.Client()
	v.client.Timeout = 8 * time.Second
	v.root = front.URL + s.prefix
	t.Cleanup(func() {
		front.Close()
		if err := s.close(); err != nil {
			t.Error(err)
		}
	})
	return v
}

func (s *sample) check(t *testing.T, path, field, val string, status int, outcome string, expected int32) {
	t.Helper()
	req, err := http.NewRequest("GET", s.root+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if field != "" {
		req.Header.Set(field, val)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := ""
	if status == 200 {
		want = artifact
		if path == "index" {
			want = "metadata"
		}
	}
	if resp.StatusCode != status || string(data) != want || outcome != "" && resp.Header.Get("X-Outcome") != outcome || resp.Header.Get("Cache-Control") != "no-store" || s.calls.Load() != expected {
		t.Fatalf("got status=%d length=%d outcome=%q calls=%d", resp.StatusCode, len(data), resp.Header.Get("X-Outcome"), s.calls.Load())
	}
}

func TestFreshness(t *testing.T) {
	for _, mode := range []string{"relative", "expires"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			s := setup(t, mode)
			s.check(t, "package", "", "", 200, "MISS", 1)
			time.Sleep(150 * time.Millisecond)
			s.check(t, "package", "", "", 200, "HIT", 1)
			s.check(t, "index", "Range", "bytes=0-1", 400, "", 1)
			s.check(t, "index", "", "", 200, "BYPASS", 2)
			s.check(t, "index", "", "", 200, "BYPASS", 3)
			s.check(t, "package", "Cache-Control", "no-cache", 200, "BYPASS", 4)
			s.check(t, "package", "If-None-Match", "\"tag\"", 304, "BYPASS", 5)
			s.check(t, "package", "Cache-Control", "only-if-cached", 504, "", 5)
			s.check(t, "package", "Cookie", "a=b", 400, "", 5)
			s.check(t, "package", "Authorization", "deny", 400, "", 5)
			s.check(t, "package?extra", "", "", 400, "", 5)
			s.check(t, "missing", "", "", 404, "", 5)
			time.Sleep(4150 * time.Millisecond)
			s.down.Store(true)
			s.check(t, "package", "", "", 502, "", 6)
			s.down.Store(false)
			s.check(t, "package", "", "", 200, "MISS", 7)
			s.withdraw()
			s.check(t, "package", "", "", 503, "", 7)
		})
	}
}

func TestNoReuse(t *testing.T) {
	for _, mode := range strings.Fields("old aged ambiguous conflict private vary full bad-age tamper truncated partial 304 inactive wrong-ca") {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			s := setup(t, mode)
			status := 200
			switch mode {
			case "bad-age", "tamper", "truncated", "partial", "304", "wrong-ca":
				status = 502
			case "inactive":
				status = 503
			}
			for n := int32(1); n <= 2; n++ {
				calls := n
				if mode == "inactive" || mode == "wrong-ca" {
					calls = 0
				}
				s.check(t, "package", "", "", status, "", calls)
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}

func TestDamagedDisk(t *testing.T) {
	s := setup(t, "disk")
	s.check(t, "package", "", "", 200, "MISS", 1)
	until := time.Now().Add(time.Second)
	for s.disk.Stats().ItemCount == 0 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	files, err := filepath.Glob(filepath.Join(s.dir, "body", "v1", "*"))
	if err != nil || len(files) != 1 {
		t.Fatal("expected one published body")
	}
	if err := os.WriteFile(files[0], []byte(strings.Repeat("x", len(artifact))), 0600); err != nil {
		t.Fatal(err)
	}
	s.check(t, "package", "", "", 200, "MISS", 2)
}

func TestSharedBudget(t *testing.T) {
	b := &budget{available: 10, measure: func() (uint64, uint64, bool) { return 1024, 10, true }}
	a, _ := b.NewLease(context.Background(), "a")
	c, _ := b.NewLease(context.Background(), "c")
	if a.Reserve(8) != nil || c.Reserve(3) == nil {
		t.Fatal("overcommit")
	}
	a.Release(1)
	if c.Reserve(3) != nil {
		t.Fatal("partial release")
	}
	a.Close()
	a.Close()
	if a.Reserve(1) == nil || c.Reserve(8) == nil || c.Reserve(7) != nil {
		t.Fatal("lease lifetime")
	}
	c.Close()
	if b.available != 10 {
		t.Fatal("leak")
	}
}

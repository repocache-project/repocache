package packagecache

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Three synthetic generations exercise the inventory consumer. Native
// signature verification is a separate container test.
func TestGenerationBoundary(t *testing.T) {
	volume, err := openStore(t.TempDir(), fixtureLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := volume.disk.Close(); err != nil {
			t.Error(err)
		}
	}()
	var calls, version atomic.Int32
	version.Store(1)
	pause := make(chan struct{})
	release := make(chan struct{})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := version.Load()
		if r.URL.Path == "/repo/index" {
			fmt.Fprintf(w, "index-%d", v)
			return
		}
		n := calls.Add(1)
		if n == 1 {
			close(pause)
			select {
			case <-release:
			case <-time.After(3 * time.Second):
				w.WriteHeader(503)
				return
			}
		}
		w.Header().Set("Cache-Control", "public, max-age=120")
		fmt.Fprintf(w, "version-%d", v)
	}))
	defer origin.Close()
	var current atomic.Pointer[route]
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.Load().ServeHTTP(w, r) }))
	defer front.Close()
	client := front.Client()
	client.Timeout = 6 * time.Second
	var routes []*route
	defer func() {
		for _, s := range routes {
			if err := s.close(); err != nil {
				t.Error(err)
			}
		}
	}()
	install := func(v int) {
		i := inventory{Origin: origin.URL + "/repo/", Repository: "test", Generation: fmt.Sprint(v), Signer: "key", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("version-%d", v)))), Package: "payload", Metadata: map[string]string{"index": fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("index-%d", v))))}, Until: time.Now().Add(time.Minute)}
		next, err := newRoute(i, front.Listener.Addr().String(), origin.Certificate(), volume)
		if err != nil {
			t.Fatal(err)
		}
		routes = append(routes, next)
		if prev := current.Load(); prev != nil {
			prev.withdraw()
		}
		current.Store(next)
	}
	get := func(path string) string {
		resp, err := client.Get(front.URL + "/__repocache/repos/test/" + path)
		if err != nil {
			return "error"
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return "read error"
		}
		return fmt.Sprintf("%d/%s/%s", resp.StatusCode, resp.Header.Get("X-Outcome"), data)
	}
	check := func(step, actual, expected string, n int32) {
		t.Helper()
		t.Logf("%s result=%s origin_package_GETs=%d", step, actual, calls.Load())
		if actual != expected || calls.Load() != n {
			t.Fatal(step)
		}
	}
	install(1)
	first := make(chan string, 1)
	go func() { first <- get("payload") }()
	select {
	case <-pause:
	case <-time.After(3 * time.Second):
		t.Fatal("origin never started")
	}
	version.Store(2)
	install(2)
	check("replaced", get("payload"), "200/MISS/version-2", 2)
	close(release)
	check("withdrawn-in-flight", <-first, "503//", 2)
	until := time.Now().Add(time.Second)
	for volume.disk.Stats().ItemCount < 2 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	check("second-reader", get("payload"), "200/HIT/version-2", 2)
	// Deliberately change the publisher without updating the supplied mapping.
	version.Store(3)
	check("new-metadata", get("index"), "200/BYPASS/index-3", 2)
	check("changed-index", get("payload"), "503//", 2)
	version.Store(2)
	check("reverted-index", get("index"), "200/BYPASS/index-2", 2)
	check("no-reactivation", get("payload"), "503//", 2)
	version.Store(3)
	install(3)
	check("map-refreshed", get("payload"), "200/MISS/version-3", 3)
}

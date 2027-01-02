package packagecache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cache "github.com/soulteary/httpcache-kit/v4"
)

func TestGlobalCapacity(t *testing.T) {
	dir := t.TempDir()
	const maxBytes = 144 << 10
	const staging = 2 << 20
	const bodySize = 64 << 10
	protected := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(protected, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	var b *budget
	open := func() cache.ExtendedCache {
		l := fixtureLimits
		l.entries, l.temporary, l.retention = maxBytes, staging, 3*time.Second
		root := filepath.Join(dir, "disk")
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		volume, err := openStore(root, l)
		if err != nil {
			t.Fatal(err)
		}
		b = volume.stage
		return volume.disk
	}
	d := open()
	key := func(id int) string { return fmt.Sprintf("repo-%d/same-path", id) }
	payload := func(id int) []byte { return bytes.Repeat([]byte{byte(id)}, bodySize) }
	write := func(id int) error {
		res := cache.NewResourceBytes(200, payload(id), http.Header{"Cache-Control": {"public, max-age=600"}, "Content-Length": {fmt.Sprint(bodySize)}, "Date": {time.Now().UTC().Format(http.TimeFormat)}})
		defer res.Close()
		return d.Store(res, key(id))
	}
	observe := func(phase string, want int) {
		s := d.Stats()
		t.Logf("%s live=%d logical=%d cap=%d temporary_held=%d", phase, s.ItemCount, s.TotalSize, maxBytes, staging-b.available)
		if s.ItemCount != want || s.TotalSize > maxBytes || s.TotalSize < int64(want*bodySize) || b.available != staging {
			t.Fatal("pool accounting")
		}
	}
	for i := 1; i <= 4; i++ {
		if err := write(i); err != nil {
			t.Fatal(err)
		}
		observe(key(i), min(i, 2))
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d = open()
	defer d.Close()
	observe("restart", 2)
	for i := 1; i <= 4; i++ {
		res, err := d.Retrieve(key(i))
		if i <= 2 {
			if err == nil {
				res.Close()
				t.Fatal("unexpected old entry")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(res)
		res.Close()
		if err != nil || !bytes.Equal(data, payload(i)) {
			t.Fatal("wrong origin")
		}
	}
	// Deliberately skip the route guard and fail backend staging after
	// capacity admission. A victim may already have been evicted.
	b.available = 0
	if err := write(5); err == nil {
		t.Fatal("write during stage exhaustion")
	}
	b.available = staging
	survivors := d.Stats().ItemCount
	if survivors < 1 || survivors > 2 {
		t.Fatal("excessive eviction")
	}
	observe("stage refused", survivors)
	if err := write(6); err != nil {
		t.Fatal(err)
	}
	observe("recovered", 2)
	var wg sync.WaitGroup
	failed := make(chan error, 4)
	for i := 7; i <= 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); failed <- write(i) }()
	}
	wg.Wait()
	close(failed)
	success := 0
	for err := range failed {
		if err != nil {
			t.Logf("bounded concurrency refusal %v", err)
		} else {
			success++
		}
	}
	if success < 2 {
		t.Fatal("no progress")
	}
	observe("four writers", 2)
	time.Sleep(3150 * time.Millisecond)
	d.Cleanup()
	observe("retention sweep", 0)
	if data, err := os.ReadFile(protected); err != nil || string(data) != "preserve" {
		t.Fatal("non-cache data")
	}
}

func TestPressureRecovery(t *testing.T) {
	s := setup(t, "pressure")
	b := s.stage
	l := b.limits
	threshold := l.floor + uint64(l.temporary)
	var free uint64
	var inode uint64
	var known bool
	b.measure = func() (uint64, uint64, bool) { return free, inode, known }
	for i, sample := range []struct {
		bytes, files uint64
		known        bool
	}{
		{threshold, l.inodes + 1, true},
		{threshold + l.margin, l.inodes + 1, true},
		{threshold + l.margin + 1, l.inodes, true},
		{threshold + l.margin + 1, l.inodes + 1, false},
	} {
		free, inode, known = sample.bytes, sample.files, sample.known
		s.check(t, "package", "", "", 200, "BYPASS", int32(i+1))
		if s.disk.Stats().ItemCount != 0 || !b.blocked {
			t.Fatal("cache active under pressure")
		}
	}
	free, inode, known = threshold+l.margin+1, l.inodes+1, true
	s.check(t, "package", "", "", 200, "MISS", 5)
	until := time.Now().Add(time.Second)
	for s.disk.Stats().ItemCount == 0 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	s.check(t, "package", "", "", 200, "HIT", 5)
}

func TestPressureDuringStage(t *testing.T) {
	b := &budget{limits: fixtureLimits, available: fixtureLimits.temporary}
	ok := true
	b.measure = func() (uint64, uint64, bool) { return 200 << 20, 1000, ok }
	lease, err := b.NewLease(context.Background(), cache.StageHandlerBody)
	if err != nil || lease.Reserve(512) != nil {
		t.Fatal("first stage refused")
	}
	ok = false
	if lease.Reserve(1) == nil || b.admit() {
		t.Fatal("unsafe growth")
	}
	lease.Close()
	if b.available != fixtureLimits.temporary {
		t.Fatal("leaked reservation")
	}
	b.measure = nil
	if b.admit() {
		t.Fatal("no observer")
	}
}

// Real TLS requests to one authority. Change only one trusted input at a
// time. Even identical package bytes must not merge these cache entries.
func TestOneStoreAcrossRoutes(t *testing.T) {
	volume, err := openStore(t.TempDir(), fixtureLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := volume.disk.Close(); err != nil {
			t.Error(err)
		}
	}()
	var calls atomic.Int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=120")
		fmt.Fprint(w, artifact)
	})
	a := httptest.NewTLSServer(origin)
	defer a.Close()
	b := httptest.NewTLSServer(origin)
	defer b.Close()
	var current atomic.Pointer[route]
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.Load().ServeHTTP(w, r) }))
	defer front.Close()
	i := inventory{Origin: a.URL + "/repo/", Repository: "first", Generation: "1", Signer: "key", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(artifact))), Package: "payload", Until: time.Now().Add(time.Minute)}
	for n := 1; n <= 5; n++ {
		cert := a.Certificate()
		switch n {
		case 2:
			i.Repository = "second"
		case 3:
			i.Signer = "other"
		case 4:
			i.Generation = "2"
		case 5:
			i.Origin = b.URL + "/repo/"
			cert = b.Certificate()
		}
		s, err := newRoute(i, front.Listener.Addr().String(), cert, volume)
		if err != nil {
			t.Fatal(err)
		}
		current.Store(s)
		for _, want := range []string{"MISS", "HIT"} {
			resp, err := front.Client().Get(front.URL + s.prefix + i.Package)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(data) != artifact || resp.Header.Get("X-Outcome") != want || int(calls.Load()) != n {
				t.Fatalf("generation %d expected %s", n, want)
			}
			until := time.Now().Add(time.Second)
			for volume.disk.Stats().ItemCount < n && time.Now().Before(until) {
				time.Sleep(10 * time.Millisecond)
			}
		}
		s.withdraw()
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
	}
	if volume.disk.Stats().ItemCount != 5 {
		t.Fatal("namespace collision")
	}
}

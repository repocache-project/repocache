package packagecache

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

var fixtureLimits = limits{entries: 16 << 20, temporary: 8 << 20, retention: time.Hour, floor: 32 << 20, margin: 4 << 20, inodes: 128}

// This server exists only in the test binary, in the disposable native job.
func TestNativeFixture(t *testing.T) {
	if os.Getenv("REPOCACHE_DISPOSABLE_SIGNED_ROUTE_CI") != "1" {
		t.Skip("container only")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Geteuid() != 0 {
		t.Fatal("disposable test container required")
	}
	var in struct {
		inventory
		CA, Cert, Key, Events string
	}
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(in.CA)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("expected test CA")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	volume, err := openStore(t.TempDir(), fixtureLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := volume.disk.Close(); err != nil {
			t.Error(err)
		}
	}()
	s, err := newRoute(in.inventory, l.Addr().String(), ca, volume)
	if err != nil {
		t.Fatal(err)
	}
	events, err := os.OpenFile(in.Events, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	srv := &http.Server{ReadTimeout: 8 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16384,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Protocols: new(http.Protocols),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.ServeHTTP(w, r)
			if r.URL.Path == s.prefix+s.Package && r.Method == "GET" {
				if _, err := fmt.Fprintln(events, w.Header().Get("X-Outcome")); err != nil {
					t.Error(err)
				}
			}
		})}
	srv.Protocols.SetHTTP1(true)
	cert, err := tls.LoadX509KeyPair(in.Cert, in.Key)
	if err != nil {
		t.Fatal(err)
	}
	srv.TLSConfig.Certificates = []tls.Certificate{cert}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(l, "", "") }()
	fmt.Println("READY", l.Addr().String())
	_, _ = io.Copy(io.Discard, os.Stdin)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != http.ErrServerClosed {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
}

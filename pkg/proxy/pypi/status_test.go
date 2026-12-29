package pypi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/lukaszraczylo/gohoarder/pkg/cache"
	"github.com/lukaszraczylo/gohoarder/pkg/metadata/gormstore"
	"github.com/lukaszraczylo/gohoarder/pkg/network"
	"github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem"
)

type blockingScanner struct{}

func (blockingScanner) ScanPackage(context.Context, string, string, string, string) error { return nil }

func (blockingScanner) CheckVulnerabilities(context.Context, string, string, string) (bool, string, error) {
	return true, "critical CVE", nil
}

func newStatusHandler(t *testing.T, scanner cache.ScannerInterface, status int) *Handler {
	t.Helper()
	return newUpstreamHandler(t, scanner, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("body"))
	})
}

func newUpstreamHandler(t *testing.T, scanner cache.ScannerInterface, serveUpstream http.HandlerFunc) *Handler {
	t.Helper()
	upstream := httptest.NewServer(serveUpstream)
	t.Cleanup(upstream.Close)
	store, err := filesystem.New(t.TempDir(), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := gormstore.NewV2(gormstore.Config{Driver: "sqlite", DSN: gormstore.BuildSQLiteDSN(filepath.Join(t.TempDir(), "m.db"), true)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := cache.New(store, meta, scanner, nil, cache.Config{ScanWaitTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	client := network.NewClient(network.Config{Timeout: 5 * time.Second, MaxRetries: 1})
	return New(manager, client, Config{Upstream: upstream.URL})
}

func serve(h *Handler, path string) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w.Code
}

func TestUpstreamStatusMapping(t *testing.T) {
	paths := []string{"/", "/example/", "/example/example-1.0.0.tar.gz"}
	tests := []struct {
		name     string
		upstream int
		want     int
	}{
		{"not found", http.StatusNotFound, http.StatusNotFound},
		{"gone", http.StatusGone, http.StatusGone},
		{"bad request", http.StatusBadRequest, http.StatusBadGateway},
		{"rate limited", http.StatusTooManyRequests, http.StatusBadGateway},
		{"server error", http.StatusInternalServerError, http.StatusBadGateway},
	}
	for _, tt := range tests {
		for _, path := range paths {
			t.Run(tt.name+path, func(t *testing.T) {
				if got := serve(newStatusHandler(t, nil, tt.upstream), path); got != tt.want {
					t.Errorf("status = %d, want %d", got, tt.want)
				}
			})
		}
	}
}

func TestVulnerableDownloadStaysForbidden(t *testing.T) {
	h := newStatusHandler(t, blockingScanner{}, http.StatusOK)
	const path = "/example/example-1.0.0.tar.gz"
	serve(h, path) // caches the file; the block applies from the scan result
	if got := serve(h, path); got != http.StatusForbidden {
		t.Errorf("status = %d, want %d", got, http.StatusForbidden)
	}
}

func TestPrivateArtifactNeedsCredentialsUpstreamAccepts(t *testing.T) {
	h := newUpstreamHandler(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	// The anonymous request comes first: it caches the artifact as private.
	steps := []struct {
		auth string
		want int
	}{
		{"", http.StatusForbidden},
		{"Bearer good", http.StatusOK},
		{"Bearer bad", http.StatusForbidden},
	}
	for _, step := range steps {
		r := httptest.NewRequest(http.MethodGet, "/private/private-1.0.0.tar.gz", nil)
		r.Header.Set("Authorization", step.auth)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != step.want {
			t.Errorf("Authorization %q: status = %d, want %d", step.auth, w.Code, step.want)
		}
	}
}

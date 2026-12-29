package goproxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	secret  = "SECRET-BYTES"
	refusal = "UPSTREAM-REFUSAL"
)

// privateUpstream serves secret to "Bearer good" only.
func privateUpstream(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer good" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(refusal))
		return
	}
	_, _ = w.Write([]byte(secret))
}

func request(h *Handler, path, authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("Authorization", authorization)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, h *Handler, path, authorization string, status int) {
	t.Helper()
	w := request(h, path, authorization)
	if w.Code != status {
		t.Errorf("%s with %q: status = %d, want %d", path, authorization, w.Code, status)
	}
	body := w.Body.String()
	if got, want := strings.Contains(body, secret), status == http.StatusOK; got != want {
		t.Errorf("%s with %q: artifact served = %v, want %v", path, authorization, got, want)
	}
	if strings.Contains(body, refusal) {
		t.Errorf("%s with %q: upstream refusal body served", path, authorization)
	}
}

var privatePaths = []string{
	"/example.invalid/private/@v/list",
	"/example.invalid/private/@v/v1.0.0.info",
	"/example.invalid/private/@v/v1.0.0.mod",
	"/example.invalid/private/@v/v1.0.0.zip",
	"/example.invalid/private/@latest",
}

func TestPrivateArtifactCachedByATokenStaysPrivate(t *testing.T) {
	for _, path := range privatePaths {
		t.Run(path, func(t *testing.T) {
			h := newUpstreamHandler(t, nil, privateUpstream)
			expect(t, h, path, "Bearer good", http.StatusOK)
			expect(t, h, path, "", http.StatusNotFound)
			expect(t, h, path, "Bearer bad", http.StatusNotFound)
			expect(t, h, path, "Bearer good", http.StatusOK)
		})
	}
}

func TestRefusedRequestIsNotCached(t *testing.T) {
	for _, path := range privatePaths {
		t.Run(path, func(t *testing.T) {
			h := newUpstreamHandler(t, nil, privateUpstream)
			expect(t, h, path, "", http.StatusNotFound)
			expect(t, h, path, "Bearer good", http.StatusOK)
		})
	}
}

func TestPublicArtifactCachedByATokenServesAnonymous(t *testing.T) {
	for _, path := range privatePaths {
		t.Run(path, func(t *testing.T) {
			down := false
			h := newUpstreamHandler(t, nil, func(w http.ResponseWriter, _ *http.Request) {
				if down {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				_, _ = w.Write([]byte(secret))
			})
			expect(t, h, path, "Bearer good", http.StatusOK)
			down = true // a public entry needs no further upstream request
			expect(t, h, path, "", http.StatusOK)
		})
	}
}

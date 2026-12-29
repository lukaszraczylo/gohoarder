package npm

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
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
	"/private/-/private-1.0.0.tgz",
}

func TestPrivateArtifactCachedByATokenStaysPrivate(t *testing.T) {
	for _, path := range privatePaths {
		t.Run(path, func(t *testing.T) {
			h := newUpstreamHandler(t, nil, privateUpstream)
			expect(t, h, path, "Bearer good", http.StatusOK)
			expect(t, h, path, "", http.StatusForbidden)
			expect(t, h, path, "Bearer bad", http.StatusForbidden)
			expect(t, h, path, "Bearer good", http.StatusOK)
		})
	}
}

func TestRefusedRequestIsNotCached(t *testing.T) {
	for _, path := range privatePaths {
		t.Run(path, func(t *testing.T) {
			h := newUpstreamHandler(t, nil, privateUpstream)
			expect(t, h, path, "", http.StatusUnauthorized)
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

func TestRefusedLeaderDoesNotFailAWaitingToken(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	h := newUpstreamHandler(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" && r.Method == http.MethodGet {
			close(arrived)
			<-release
		}
		privateUpstream(w, r)
	})
	const path = "/private/-/private-1.0.0.tgz"

	leader, waiter := make(chan int, 1), make(chan *httptest.ResponseRecorder, 1)
	go func() { leader <- request(h, path, "").Code }()
	<-arrived
	go func() { waiter <- request(h, path, "Bearer good") }()
	waitForSharedFetch(t)
	close(release)

	if got := <-leader; got != http.StatusUnauthorized {
		t.Errorf("leader status = %d, want %d", got, http.StatusUnauthorized)
	}
	if w := <-waiter; w.Code != http.StatusOK || w.Body.String() != secret {
		t.Errorf("waiter = %d %q, want the artifact", w.Code, w.Body.String())
	}
}

// waitForSharedFetch returns once a second request has joined the fetch in flight.
func waitForSharedFetch(t *testing.T) {
	t.Helper()
	stacks := make([]byte, 1<<20)
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(string(stacks[:runtime.Stack(stacks, true)]), "singleflight.(*Group).Do(") < 2 {
		if time.Now().After(deadline) {
			t.Fatal("second request never joined the fetch")
		}
		runtime.Gosched()
	}
}

func TestUpstreamWithoutHeadStillServesValidCredentials(t *testing.T) {
	h := newUpstreamHandler(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		privateUpstream(w, r)
	})
	const path = "/private/-/private-1.0.0.tgz"
	expect(t, h, path, "Bearer good", http.StatusOK)
	expect(t, h, path, "Bearer good", http.StatusOK)
	expect(t, h, path, "", http.StatusForbidden)
}

func TestOnlyAStatedRefusalIsRemembered(t *testing.T) {
	down, heads := false, 0
	h := newUpstreamHandler(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			heads++
			if down {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if r.Header.Get("Authorization") == "Bearer bad" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		privateUpstream(w, r)
	})
	const path = "/private/-/private-1.0.0.tgz"
	down = true // the download succeeds, the access check cannot tell
	expect(t, h, path, "Bearer good", http.StatusForbidden)
	down = false
	expect(t, h, path, "Bearer good", http.StatusOK)

	before := heads
	expect(t, h, path, "Bearer bad", http.StatusForbidden)
	expect(t, h, path, "Bearer bad", http.StatusForbidden)
	if got := heads - before; got != 1 {
		t.Errorf("upstream checks for a refused token = %d, want 1", got)
	}
}

package network

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// trustServer adds the test server CA to the TLS config the transport already has, so the
// transport keeps every other setting it was built with.
func trustServer(t *testing.T, tr *http.Transport, srv *httptest.Server) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tr.TLSClientConfig.RootCAs = pool
}

// A cross-host redirect to an HTTP/2 TLS server goes through the hop transport. proxy.golang.org
// sends every module zip to storage.googleapis.com this way.
func TestCrossHostRedirectToHTTP2Server(t *testing.T) {
	var proto atomic.Int64
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto.Store(int64(r.ProtoMajor))
		_, _ = io.WriteString(w, "zip")
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()

	origin := httptest.NewServer(http.RedirectHandler(target.URL+"/mod.zip", http.StatusFound))
	defer origin.Close()

	c := NewClient(Config{Timeout: 5 * time.Second, MaxRetries: 1, AllowPrivateRedirects: true})
	trustServer(t, c.hopClient.Transport.(*http.Transport), target)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	body, status, err := c.GetWithRedirectCheck(ctx, strings.Replace(origin.URL, "127.0.0.1", "localhost", 1), nil, nil)
	require.NoError(t, err)
	defer body.Close()
	got, err := io.ReadAll(body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "zip", string(got))
	require.Equal(t, int64(2), proto.Load(), "the hop must speak the protocol it offers in ALPN")
}

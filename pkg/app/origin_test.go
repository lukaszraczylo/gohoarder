package app

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func reqWithOrigin(origin string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "/ws", nil)
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	r.Host = "app.example.com"
	return r
}

// Scheme-default ports (443, 80) do not distinguish origins.
func TestBuildCheckOrigin_DefaultPortNormalization(t *testing.T) {
	check := buildCheckOrigin([]string{"https://app.example.com"})

	assert.True(t, check(reqWithOrigin("https://app.example.com")))
	assert.True(t, check(reqWithOrigin("https://app.example.com:443")))
	assert.False(t, check(reqWithOrigin("https://app.example.com:8443")))

	checkHTTP := buildCheckOrigin([]string{"http://app.example.com"})
	assert.True(t, checkHTTP(reqWithOrigin("http://app.example.com:80")))
	assert.True(t, checkHTTP(reqWithOrigin("http://app.example.com")))
}

func TestBuildCheckOrigin_NonDefaultPortPreserved(t *testing.T) {
	check := buildCheckOrigin([]string{"https://app.example.com:8443"})

	assert.True(t, check(reqWithOrigin("https://app.example.com:8443")))
	assert.False(t, check(reqWithOrigin("https://app.example.com")))
}

// A wildcard matches the apex and subdomains, whatever the port of the origin.
func TestBuildCheckOrigin_Wildcard(t *testing.T) {
	check := buildCheckOrigin([]string{"https://*.example.com"})

	assert.True(t, check(reqWithOrigin("https://example.com")))
	assert.True(t, check(reqWithOrigin("https://cdn.example.com")))
	assert.True(t, check(reqWithOrigin("https://cdn.example.com:443")))
	assert.False(t, check(reqWithOrigin("https://example.org")))
}

func TestBuildCheckOrigin_SchemeMismatch(t *testing.T) {
	check := buildCheckOrigin([]string{"https://app.example.com"})

	assert.False(t, check(reqWithOrigin("http://app.example.com")))
}

// With an empty allowlist only the request Host is allowed.
func TestBuildCheckOrigin_SameOriginFallback(t *testing.T) {
	check := buildCheckOrigin(nil)

	r := reqWithOrigin("https://app.example.com")
	assert.True(t, check(r))

	r2 := reqWithOrigin("https://other.example.com")
	assert.False(t, check(r2))
}

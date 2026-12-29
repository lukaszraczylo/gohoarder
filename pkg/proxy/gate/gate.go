// Package gate keeps artifacts that need credentials away from callers that the upstream refuses.
package gate

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"time"

	"github.com/lukaszraczylo/gohoarder/pkg/auth"
	"github.com/lukaszraczylo/gohoarder/pkg/cache"
	"github.com/lukaszraczylo/gohoarder/pkg/metadata"
	"github.com/lukaszraczylo/gohoarder/pkg/network"
	"github.com/rs/zerolog/log"
)

const verdictTTL = 5 * time.Minute

// GetFunc fetches url from upstream.
type GetFunc func(ctx context.Context, url string, headers map[string]string) (io.ReadCloser, int, error)

// CheckFunc reports whether credentials may read target upstream; empty credentials mean anonymous.
type CheckFunc func(ctx context.Context, target, credentials string) (bool, error)

// Request names a cache entry and how to fetch it.
type Request struct {
	Registry       string
	Name           string
	Version        string
	ReleaseVersion string
	URL            string
	Headers        map[string]string
	// Credentials is the caller's Authorization value, empty for an anonymous fetch.
	Credentials string
	// Provider is stored on entries that need credentials.
	Provider string
}

// Fetch returns a cache.FetchFunc that downloads req.URL. Only a 200 is returned as data. A download
// made with credentials is public only if check confirms anonymous access.
func Fetch(req Request, get GetFunc, check CheckFunc) cache.FetchFunc {
	return func(ctx context.Context) (*cache.FetchResult, error) {
		headers := maps.Clone(req.Headers)
		if req.Credentials != "" {
			if headers == nil {
				headers = map[string]string{}
			}
			headers["Authorization"] = req.Credentials
		}

		body, status, err := get(ctx, req.URL, headers)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			_ = body.Close() // #nosec G104 -- Cleanup, error not critical
			return nil, &network.StatusError{Code: status}
		}

		result := &cache.FetchResult{Data: body, UpstreamURL: req.URL, ReleaseVersion: req.ReleaseVersion}
		if req.Credentials != "" {
			public, checkErr := check(ctx, req.URL, "")
			if !public {
				log.Debug().Err(checkErr).Str("url", req.URL).Msg("No anonymous access, storing as private")
				result.RequiresAuth = true
				result.AuthProvider = req.Provider
			}
		}
		return result, nil
	}
}

// Gate is the cache and access check of one proxy handler.
type Gate struct {
	cache    *cache.Manager
	verdicts *auth.ValidationCache
	hasher   *auth.CredentialHasher
}

// New returns a Gate over manager.
func New(manager *cache.Manager) *Gate {
	return &Gate{cache: manager, verdicts: auth.NewValidationCache(verdictTTL), hasher: auth.NewCredentialHasher()}
}

// Get returns the cache entry. Concurrent callers share one fetch whatever their credentials, so a
// caller with credentials that receives another caller's refusal fetches once more on its own.
func (g *Gate) Get(ctx context.Context, req Request, fetch cache.FetchFunc) (*cache.CacheEntry, error) {
	fetched := false
	own := func(ctx context.Context) (*cache.FetchResult, error) {
		fetched = true
		return fetch(ctx)
	}

	entry, err := g.cache.Get(ctx, req.Registry, req.Name, req.Version, own)
	if err != nil && !fetched && req.Credentials != "" && refused(err) {
		return g.cache.GetUnshared(ctx, req.Registry, req.Name, req.Version, own)
	}
	return entry, err
}

// refused includes 404 because registries answer it to hide private artifacts.
func refused(err error) bool {
	var se *network.StatusError
	if !errors.As(err, &se) {
		return false
	}
	return se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden || se.Code == http.StatusNotFound
}

// Allowed reports whether credentials may read pkg. Public entries need no check. For private ones, a
// grant or a stated refusal is kept for verdictTTL per credential and target; a failed check refuses
// only this request.
func (g *Gate) Allowed(ctx context.Context, pkg *metadata.Package, credentials, target string, check CheckFunc) bool {
	if pkg == nil || !pkg.RequiresAuth {
		return true
	}

	credHash := g.hasher.Hash(credentials)
	if allowed, cached, _ := g.verdicts.Get(credHash, target); cached {
		return allowed
	}

	allowed, err := check(ctx, target, credentials)
	if allowed || errors.Is(err, auth.ErrAccessDenied) {
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		g.verdicts.Set(credHash, target, allowed, reason)
	}
	if !allowed {
		log.Warn().Err(err).Str("package", pkg.Name).Str("version", pkg.Version).Msg("Access denied by upstream")
	}
	return allowed
}

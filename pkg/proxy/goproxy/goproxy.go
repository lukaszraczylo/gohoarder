// Package goproxy implements the HTTP handler that proxies Go module
// requests through the GoHoarder cache.
package goproxy

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/lukaszraczylo/gohoarder/pkg/auth"
	"github.com/lukaszraczylo/gohoarder/pkg/cache"
	"github.com/lukaszraczylo/gohoarder/pkg/errors"
	"github.com/lukaszraczylo/gohoarder/pkg/network"
	"github.com/lukaszraczylo/gohoarder/pkg/proxy/gate"
	"github.com/lukaszraczylo/gohoarder/pkg/vcs"
	"github.com/rs/zerolog/log"
)

// Handler implements the GOPROXY protocol
type Handler struct {
	cache         *cache.Manager
	client        *network.Client
	credExtractor *auth.CredentialExtractor
	credValidator *auth.GoValidator
	gate          *gate.Gate
	gitFetcher    *vcs.GitFetcher
	moduleBuilder *vcs.ModuleBuilder
	upstream      string
	sumDBURL      string
}

// Config holds Go proxy configuration
type Config struct {
	CredStore *vcs.CredentialStore
	Upstream  string
	SumDBURL  string
}

// New creates a new Go proxy handler
func New(cacheManager *cache.Manager, client *network.Client, config Config) *Handler {
	if config.Upstream == "" {
		config.Upstream = "https://proxy.golang.org"
	}

	if config.SumDBURL == "" {
		config.SumDBURL = "https://sum.golang.org"
	}

	credStore := config.CredStore
	if credStore == nil {
		credStore = vcs.NewCredentialStore()
	}

	return &Handler{
		cache:         cacheManager,
		client:        client,
		upstream:      config.Upstream,
		sumDBURL:      config.SumDBURL,
		credExtractor: auth.NewCredentialExtractor(),
		credValidator: auth.NewGoValidator(),
		gate:          gate.New(cacheManager),
		gitFetcher:    vcs.NewGitFetcher("", credStore),
		moduleBuilder: vcs.NewModuleBuilder(),
	}
}

// ServeHTTP handles GOPROXY protocol requests
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// Path is already stripped by http.StripPrefix in app.go
	path := r.URL.Path

	log.Debug().
		Str("path", path).
		Msg("Processing Go proxy request")

	// Parse GOPROXY request
	// Formats:
	// /@v/list - list versions
	// /@v/$version.info - version info
	// /@v/$version.mod - go.mod file
	// /@v/$version.zip - module zip
	// /@latest - latest version

	log.Debug().Str("path", path).Msg("Go proxy request")

	if strings.HasPrefix(path, "/sumdb/") {
		h.handleSumDB(ctx, w, r, path)
	} else if strings.HasSuffix(path, "/@v/list") {
		h.handleList(ctx, w, r, path)
	} else if strings.Contains(path, "/@v/") && strings.HasSuffix(path, ".info") {
		h.handleInfo(ctx, w, r, path)
	} else if strings.Contains(path, "/@v/") && strings.HasSuffix(path, ".mod") {
		h.handleMod(ctx, w, r, path)
	} else if strings.Contains(path, "/@v/") && strings.HasSuffix(path, ".zip") {
		h.handleZip(ctx, w, r, path)
	} else if strings.HasSuffix(path, "/@latest") {
		h.handleLatest(ctx, w, r, path)
	} else {
		http.Error(w, "Invalid Go proxy request", http.StatusBadRequest)
	}
}

// moduleFile is one cached GOPROXY response.
type moduleFile struct {
	name        string
	version     string
	url         string
	contentType string
	what        string
}

// handleList handles /@v/list requests
func (h *Handler) handleList(ctx context.Context, w http.ResponseWriter, r *http.Request, path string) {
	h.serve(ctx, w, r, moduleFile{
		name: h.extractModulePath(path), version: "list", url: h.upstream + path,
		contentType: "text/plain; charset=UTF-8", what: "version list",
	}, nil)
}

// handleInfo handles /@v/$version.info requests
func (h *Handler) handleInfo(ctx context.Context, w http.ResponseWriter, r *http.Request, path string) {
	version := h.extractVersion(path, ".info")
	h.serve(ctx, w, r, moduleFile{
		name: h.extractModulePath(path) + "/@v/" + version + ".info", version: version, url: h.upstream + path,
		contentType: "application/json; charset=UTF-8", what: "version info",
	}, nil)
}

// handleMod handles /@v/$version.mod requests
func (h *Handler) handleMod(ctx context.Context, w http.ResponseWriter, r *http.Request, path string) {
	version := h.extractVersion(path, ".mod")
	h.serve(ctx, w, r, moduleFile{
		name: h.extractModulePath(path) + "/@v/" + version + ".mod", version: version, url: h.upstream + path,
		contentType: "text/plain; charset=UTF-8", what: "go.mod",
	}, nil)
}

// handleZip handles /@v/$version.zip requests
func (h *Handler) handleZip(ctx context.Context, w http.ResponseWriter, r *http.Request, path string) {
	modulePath := h.extractModulePath(path)
	version := h.extractVersion(path, ".zip")
	credentials := h.credExtractor.Extract(r)

	h.serve(ctx, w, r, moduleFile{
		name: modulePath + "/@v/" + version + ".zip", version: version, url: h.upstream + path,
		contentType: "application/zip", what: "module zip",
	}, func(upstream cache.FetchFunc) cache.FetchFunc {
		// A 404 or 403 from the proxy can be a private module, so try git.
		return func(ctx context.Context) (*cache.FetchResult, error) {
			result, err := upstream(ctx)
			var status *network.StatusError
			if !stderrors.As(err, &status) || (status.Code != http.StatusNotFound && status.Code != http.StatusForbidden) {
				return result, err
			}
			result, gitErr := h.fetchModuleFromGit(ctx, modulePath, version, credentials)
			if gitErr != nil {
				return nil, fmt.Errorf("%w: %w", status, gitErr)
			}
			return result, nil
		}
	})
}

// handleLatest handles /@latest requests
func (h *Handler) handleLatest(ctx context.Context, w http.ResponseWriter, r *http.Request, path string) {
	h.serve(ctx, w, r, moduleFile{
		name: h.extractModulePath(path), version: "latest", url: h.upstream + path,
		contentType: "application/json; charset=UTF-8", what: "latest version",
	}, nil)
}

// serve answers from the cache after the access check; wrap, if set, extends the upstream fetch.
func (h *Handler) serve(ctx context.Context, w http.ResponseWriter, r *http.Request, file moduleFile,
	wrap func(cache.FetchFunc) cache.FetchFunc) {
	modulePath := h.extractModulePath(r.URL.Path)
	credentials := h.credExtractor.Extract(r)

	req := gate.Request{
		Registry: "go", Name: file.name, Version: file.version, URL: file.url,
		Credentials: credentials, Provider: h.credValidator.ProviderFor(modulePath),
	}
	fetch := gate.Fetch(req, h.client.Get, h.credValidator.ValidateProxyAccess)
	if wrap != nil {
		fetch = wrap(fetch)
	}

	entry, err := h.gate.Get(ctx, req, fetch)
	if err != nil {
		log.Error().Err(err).Str("url", file.url).Msg("Failed to fetch " + file.what)

		if ghErr, ok := err.(*errors.Error); ok && ghErr.Code == errors.ErrCodeSecurityViolation {
			http.Error(w, fmt.Sprintf("Package blocked: %s", ghErr.Message), http.StatusForbidden)
			return
		}

		http.Error(w, "Failed to fetch "+file.what, responseStatus(err))
		return
	}
	defer func() { _ = entry.Data.Close() }() // #nosec G104 -- Cleanup, error not critical

	// A module built from git has no upstream file to ask about, so git decides.
	target, check := modulePath, gate.CheckFunc(h.credValidator.ValidateAccess)
	if entry.Package != nil && fromProxy(entry.Package.UpstreamURL) {
		target, check = entry.Package.UpstreamURL, h.credValidator.ValidateProxyAccess
	}
	if !h.gate.Allowed(ctx, entry.Package, credentials, target, check) {
		// 404, as GitHub answers for a private repository.
		http.Error(w, "Module not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", file.contentType)
	_, _ = io.Copy(w, entry.Data) // #nosec G104 -- HTTP response write
}

// fromProxy tells a GOPROXY file URL from the https://module@version of a git build.
func fromProxy(upstreamURL string) bool {
	return strings.Contains(upstreamURL, "/@v/") || strings.HasSuffix(upstreamURL, "/@latest")
}

// responseStatus turns 401 and 403 into 404: the go command tries its next GOPROXY entry, such as
// direct with the user's own credentials, only after 404 or 410.
func responseStatus(err error) int {
	status := network.ResponseStatus(err)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return http.StatusNotFound
	}
	return status
}

// handleSumDB handles sumdb requests (checksum database)
func (h *Handler) handleSumDB(ctx context.Context, w http.ResponseWriter, r *http.Request, path string) {
	// path format: /sumdb/sum.golang.org/...
	// Remove /sumdb/ prefix and proxy to sumdb URL
	sumdbPath := strings.TrimPrefix(path, "/sumdb/sum.golang.org")
	url := h.sumDBURL + sumdbPath

	log.Debug().Str("url", url).Msg("Proxying sumdb request")

	// Sumdb requests should not be cached, proxy directly
	body, statusCode, err := h.client.Get(ctx, url, nil)
	if err != nil {
		log.Error().Err(err).Str("url", url).Msg("Failed to fetch from sumdb")
		http.Error(w, "Failed to fetch from sumdb", http.StatusBadGateway)
		return
	}
	defer func() { _ = body.Close() }() // #nosec G104 -- Cleanup, error not critical

	if statusCode != http.StatusOK {
		log.Error().Int("status", statusCode).Str("url", url).Msg("Sumdb returned non-OK status")
		http.Error(w, "Sumdb error", statusCode)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	_, _ = io.Copy(w, body) // #nosec G104 -- HTTP response write
}

// extractVersion extracts version from path
func (h *Handler) extractVersion(path, suffix string) string {
	parts := strings.Split(path, "/@v/")
	if len(parts) != 2 {
		return ""
	}
	return strings.TrimSuffix(parts[1], suffix)
}

// extractModulePath extracts the clean module path from a GOPROXY path
// Examples:
//
//	/github.com/avast/retry-go/v4/@v/v4.6.1.zip -> github.com/avast/retry-go/v4
//	/golang.org/x/net/@v/v0.40.0.mod -> golang.org/x/net
//	/github.com/user/repo/@v/list -> github.com/user/repo
func (h *Handler) extractModulePath(path string) string {
	path = strings.TrimPrefix(path, "/")

	parts := strings.Split(path, "/@v/")
	if len(parts) > 0 {
		return parts[0]
	}

	return strings.TrimSuffix(path, "/@latest")
}

// fetchModuleFromGit fetches a Go module directly from git repository
func (h *Handler) fetchModuleFromGit(ctx context.Context, modulePath, version, credentials string) (*cache.FetchResult, error) {
	log.Info().
		Str("module", modulePath).
		Str("version", version).
		Msg("Fetching module from git repository")

	srcPath, err := h.gitFetcher.FetchModule(ctx, modulePath, version, credentials)
	if err != nil {
		return nil, fmt.Errorf("git fetch failed: %w", err)
	}
	defer h.gitFetcher.Cleanup(srcPath)

	if validateErr := h.moduleBuilder.ValidateModule(ctx, srcPath, modulePath); validateErr != nil {
		return nil, fmt.Errorf("module validation failed: %w", validateErr)
	}

	zipReader, err := h.moduleBuilder.BuildModuleZip(ctx, srcPath, modulePath, version)
	if err != nil {
		return nil, fmt.Errorf("module zip build failed: %w", err)
	}

	// No "/@v/" here: fromProxy relies on it to route the access check to git.
	sourceURL := fmt.Sprintf("https://%s@%s", modulePath, version)

	log.Info().
		Str("module", modulePath).
		Str("version", version).
		Str("source", sourceURL).
		Msg("Successfully built module from git")

	return &cache.FetchResult{
		Data:         zipReader,
		UpstreamURL:  sourceURL,
		RequiresAuth: true,
		AuthProvider: h.credValidator.ProviderFor(modulePath),
	}, nil
}

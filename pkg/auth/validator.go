package auth

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// CredentialValidator validates credentials with upstream registries
type CredentialValidator interface {
	// ValidateAccess reports whether credentials give access to the package. It fails closed: any doubt
	// returns false.
	ValidateAccess(ctx context.Context, packageURL string, credentials string) (bool, error)
	// Provider returns the upstream auth provider identifier stored on
	// packages that require auth (e.g. github, gitlab, npm, pypi).
	Provider() string
}

// httpAccess reports whether credentials may read url. It asks with HEAD, and with a GET whose body
// stays unread when the upstream does not allow HEAD. Every doubt is a refusal.
func httpAccess(ctx context.Context, client *http.Client, url, credentials string) (bool, error) {
	status, err := probe(ctx, client, http.MethodHead, url, credentials)
	if status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
		status, err = probe(ctx, client, http.MethodGet, url, credentials)
	}
	if err != nil {
		log.Warn().Err(err).Str("url", url).Msg("Validation request failed, denying access")
		return false, fmt.Errorf("validation failed: %w", err)
	}

	switch status {
	case http.StatusOK, http.StatusNotModified:
		return true, nil
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return false, fmt.Errorf("access denied: HTTP %d", status)
	default:
		log.Warn().Int("status", status).Str("url", url).Msg("Unexpected validation status, denying access")
		return false, fmt.Errorf("unexpected status %d", status)
	}
}

func probe(ctx context.Context, client *http.Client, method, url, credentials string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return 0, err
	}
	if credentials != "" {
		req.Header.Set("Authorization", credentials)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close() // #nosec G104 -- the status is all that is needed
	return resp.StatusCode, nil
}

// NPMValidator validates npm registry credentials
type NPMValidator struct {
	client  *http.Client
	timeout time.Duration
}

// NewNPMValidator creates a new npm credential validator
func NewNPMValidator() *NPMValidator {
	return &NPMValidator{
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
		timeout: 5 * time.Second,
	}
}

// Provider identifies this validator's upstream provider.
func (v *NPMValidator) Provider() string {
	return "npm"
}

// ValidateAccess validates npm package access using HEAD request
func (v *NPMValidator) ValidateAccess(ctx context.Context, packageURL string, credentials string) (bool, error) {
	return httpAccess(ctx, v.client, packageURL, credentials)
}

// PyPIValidator validates PyPI registry credentials
type PyPIValidator struct {
	client  *http.Client
	timeout time.Duration
}

// NewPyPIValidator creates a new PyPI credential validator
func NewPyPIValidator() *PyPIValidator {
	return &PyPIValidator{
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
		timeout: 5 * time.Second,
	}
}

// Provider identifies this validator's upstream provider.
func (v *PyPIValidator) Provider() string {
	return "pypi"
}

// ValidateAccess validates PyPI package access using HEAD request
func (v *PyPIValidator) ValidateAccess(ctx context.Context, packageURL string, credentials string) (bool, error) {
	return httpAccess(ctx, v.client, packageURL, credentials)
}

// GoValidator validates Go module credentials
type GoValidator struct {
	client  *http.Client
	timeout time.Duration
}

// NewGoValidator creates a new Go module credential validator
func NewGoValidator() *GoValidator {
	return &GoValidator{
		client:  &http.Client{Timeout: 10 * time.Second},
		timeout: 10 * time.Second,
	}
}

// Provider returns the base upstream provider identifier used when the
// registry does not distinguish hosts (e.g. a generic git host).
func (v *GoValidator) Provider() string {
	return "git"
}

// ProviderFor derives the specific provider identifier from a module path.
// Mirrors the host branching in ValidateAccess so the stored AuthProvider
// reflects the actual upstream host (github, gitlab, or a generic git host).
func (v *GoValidator) ProviderFor(modulePath string) string {
	switch {
	case strings.HasPrefix(modulePath, "github.com/"):
		return "github"
	case strings.HasPrefix(modulePath, "gitlab.com/"):
		return "gitlab"
	default:
		return "git"
	}
}

// ValidateProxyAccess checks a file that came from a module proxy over HTTP.
func (v *GoValidator) ValidateProxyAccess(ctx context.Context, fileURL, credentials string) (bool, error) {
	return httpAccess(ctx, v.client, fileURL, credentials)
}

// ValidateAccess validates Go module access using git ls-remote
func (v *GoValidator) ValidateAccess(ctx context.Context, modulePath string, credentials string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()

	if strings.HasPrefix(modulePath, "github.com/") {
		return v.validateGitHub(ctx, modulePath, credentials)
	}

	if strings.HasPrefix(modulePath, "gitlab.com/") {
		return v.validateGitLab(ctx, modulePath, credentials)
	}

	return v.validateGit(ctx, modulePath, credentials)
}

func (v *GoValidator) validateGitHub(ctx context.Context, modulePath, credentials string) (bool, error) {
	token := strings.TrimPrefix(credentials, "Bearer ")
	token = strings.TrimPrefix(token, "Token ")

	if token == "" || token == credentials {
		return false, fmt.Errorf("no GitHub token provided")
	}

	repoURL := fmt.Sprintf("https://%s.git", modulePath)

	tempDir, err := os.MkdirTemp("", "gohoarder-validate-*")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	netrcPath := filepath.Join(tempDir, ".netrc")
	netrcContent := fmt.Sprintf("machine github.com\nlogin oauth2\npassword %s\n", token)
	if writeErr := os.WriteFile(netrcPath, []byte(netrcContent), 0600); writeErr != nil {
		return false, writeErr
	}

	cmd := exec.CommandContext(ctx, "git", "ls-remote", repoURL, "HEAD") // #nosec G204 -- git command with validated URL
	cmd.Env = append(os.Environ(),
		"HOME="+tempDir,         // Use temp .netrc
		"GIT_TERMINAL_PROMPT=0", // Disable prompts
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		errMsg := string(output)
		if strings.Contains(errMsg, "could not read Username") ||
			strings.Contains(errMsg, "Authentication failed") ||
			strings.Contains(errMsg, "fatal: repository") ||
			strings.Contains(errMsg, "not found") {
			return false, fmt.Errorf("access denied: %s", strings.TrimSpace(errMsg))
		}

		// Other error (network, etc.) - fail closed.
		log.Warn().Err(err).Str("module", modulePath).Msg("Git validation failed, denying access")
		return false, fmt.Errorf("validation error: %w", err)
	}

	return true, nil
}

func (v *GoValidator) validateGitLab(ctx context.Context, modulePath, credentials string) (bool, error) {
	token := strings.TrimPrefix(credentials, "Bearer ")
	token = strings.TrimPrefix(token, "Token ")
	token = strings.TrimPrefix(token, "Private-Token ")

	if token == "" || token == credentials {
		return false, fmt.Errorf("no GitLab token provided")
	}

	repoURL := fmt.Sprintf("https://%s.git", modulePath)

	tempDir, err := os.MkdirTemp("", "gohoarder-validate-*")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	netrcPath := filepath.Join(tempDir, ".netrc")
	netrcContent := fmt.Sprintf("machine gitlab.com\nlogin oauth2\npassword %s\n", token)
	if writeErr := os.WriteFile(netrcPath, []byte(netrcContent), 0600); writeErr != nil {
		return false, writeErr
	}

	cmd := exec.CommandContext(ctx, "git", "ls-remote", repoURL, "HEAD") // #nosec G204 -- git command with validated URL
	cmd.Env = append(os.Environ(),
		"HOME="+tempDir,
		"GIT_TERMINAL_PROMPT=0",
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		errMsg := string(output)
		if strings.Contains(errMsg, "could not read Username") ||
			strings.Contains(errMsg, "Authentication failed") ||
			strings.Contains(errMsg, "not found") {
			return false, fmt.Errorf("access denied: %s", strings.TrimSpace(errMsg))
		}

		log.Warn().Err(err).Str("module", modulePath).Msg("Git validation failed, denying access")
		return false, fmt.Errorf("validation error: %w", err)
	}

	return true, nil
}

func (v *GoValidator) validateGit(ctx context.Context, modulePath, credentials string) (bool, error) {
	repoURL := fmt.Sprintf("https://%s.git", modulePath)

	cmd := exec.CommandContext(ctx, "git", "ls-remote", repoURL, "HEAD") // #nosec G204 -- git command with validated URL
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")

	output, err := cmd.CombinedOutput()
	if err != nil {
		errMsg := string(output)
		if strings.Contains(errMsg, "could not read Username") ||
			strings.Contains(errMsg, "Authentication failed") ||
			strings.Contains(errMsg, "not found") {
			return false, fmt.Errorf("access denied: %s", strings.TrimSpace(errMsg))
		}

		log.Warn().Err(err).Str("module", modulePath).Msg("Git validation failed, denying access")
		return false, fmt.Errorf("validation error: %w", err)
	}

	return true, nil
}

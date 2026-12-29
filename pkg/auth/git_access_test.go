package auth

import (
	"context"
	"errors"
	"testing"
)

func TestGitAccessMarksStatedRefusalsOnly(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	failed := errors.New("exit status 128")

	tests := []struct {
		name    string
		ctx     context.Context
		output  string
		refused bool
	}{
		{"refusal", context.Background(), "fatal: Authentication failed for 'https://example.invalid/m.git'", true},
		{"network failure", context.Background(), "fatal: unable to access: Could not resolve host", false},
		{"cancelled", cancelled, "remote: Repository not found", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allowed, err := gitAccess(tt.ctx, "example.invalid/m", tt.output, failed)
			if allowed || errors.Is(err, ErrAccessDenied) != tt.refused {
				t.Errorf("allowed = %v, err = %v, want refused = %v", allowed, err, tt.refused)
			}
		})
	}
}

package network

import (
	"errors"
	"fmt"
	"net/http"
)

// StatusError reports an upstream response that a proxy cannot serve.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("upstream returned status %d", e.Code) }

// ResponseStatus is the status a proxy sends for a failed fetch: 401, 403, 404 and 410 pass
// through because package clients act on them, all other failures are 502.
func ResponseStatus(err error) int {
	var se *StatusError
	if errors.As(err, &se) {
		switch se.Code {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
			return se.Code
		}
	}
	return http.StatusBadGateway
}

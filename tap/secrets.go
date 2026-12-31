package tap

import (
	"net/http"
	"regexp"
)

// secretHeaders authenticate one request. The library stores every X-Amz-*
// header as object metadata, so these must not reach it.
var secretHeaders = []string{"X-Amz-Security-Token", "X-Amz-Date", "X-Amz-Content-Sha256"}

// dropSecrets removes them once the signature has been checked.
func dropSecrets(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.Clone(r.Context())
		for _, name := range secretHeaders {
			r.Header.Del(name)
		}
		next.ServeHTTP(w, r)
	})
}

// forget removes them from stored metadata, which v0.5.0 and older wrote.
func forget(meta map[string]string) {
	for _, name := range secretHeaders {
		delete(meta, name)
	}
}

// A canonical request holds the token as a header line or a query parameter.
var tokenValue = regexp.MustCompile(`(?i)(x-amz-security-token[:=])[^&\n]+`)

// redacted is a copy of a failure that is safe to keep in the request log.
func redacted(failure *authError) *authError {
	if failure == nil {
		return nil
	}
	c := *failure
	c.CanonicalRequest = tokenValue.ReplaceAllString(c.CanonicalRequest, "${1}REDACTED")
	return &c
}

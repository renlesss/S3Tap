package tap

import (
	"crypto/hmac"
	"encoding/hex"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// diagnose re-signs the request with one common mistake at a time. A match
// with the client's signature shows which mistake it made.
func diagnose(r *http.Request, secret, date, scope, signature string) string {
	matches := func(secret string, p parts) bool {
		got := sign(signingKey(secret, scope), stringToSign(date, scope, p.canonical()))
		return hmac.Equal([]byte(hex.EncodeToString(got)), []byte(signature))
	}
	base := requestParts(r)

	for _, bad := range []string{secret + "\n", secret + "\r\n", secret + " ", " " + secret, `"` + secret + `"`, "'" + secret + "'"} {
		if matches(bad, base) {
			return "Your client's secret key has extra whitespace, a newline or quotes around it. Check the environment variable or config file."
		}
	}

	type mistake struct {
		hint  string
		apply func(*parts)
	}
	var mistakes []mistake
	path := func(value, hint string) {
		if value != base.path {
			mistakes = append(mistakes, mistake{hint, func(p *parts) { p.path = value }})
		}
	}
	path(r.URL.EscapedPath(), "Your client signed the path exactly as it was sent. Sign it URL-encoded: everything except letters, digits and - . _ ~ / becomes %XX (= is %3D, + is %2B, ( is %28).")
	path(strings.ReplaceAll(base.path, "%", "%25"), "Your client URL-encoded the path twice. S3 expects it encoded once.")
	path(r.URL.Path, "Your client signed the path without URL-encoding it.")
	if trimmed, ok := strings.CutSuffix(base.path, "/"); ok && trimmed != "" {
		path(trimmed, "Your client signed the path without the trailing slash. Something added it after signing.")
	} else {
		path(base.path+"/", "Your client signed the path with a trailing slash. Something removed it after signing.")
	}
	if prefix := strings.TrimRight(r.Header.Get("X-Forwarded-Prefix"), "/"); prefix != "" {
		path(prefix+base.path, "Your client signed the path including "+prefix+", which the proxy stripped.")
	}

	query := func(value, hint string) {
		if value != base.query {
			mistakes = append(mistakes, mistake{hint, func(p *parts) { p.query = value }})
		}
	}
	var raw []string
	for _, part := range strings.Split(r.URL.RawQuery, "&") {
		if part != "" && !strings.HasPrefix(part, "X-Amz-Signature=") {
			if !strings.Contains(part, "=") {
				part += "="
			}
			raw = append(raw, part)
		}
	}
	query(strings.Join(raw, "&"), "Your client did not sort or re-encode the query parameters before signing.")
	query(plusQuery(signedQuery(r)), "Your client encoded spaces in the query as + instead of %20.")

	host := func(value, hint string) {
		if value != "" && slices.Contains(base.names, "host") && value != base.headers["host"] {
			mistakes = append(mistakes, mistake{hint, func(p *parts) { p.headers["host"] = value }})
		}
	}
	if name, port, err := net.SplitHostPort(r.Host); err == nil {
		host(name, "Your client signed Host without the port, but sent it with the port.")
		for _, other := range []string{"localhost", "127.0.0.1"} {
			host(net.JoinHostPort(other, port), "Your client signed Host "+net.JoinHostPort(other, port)+" but the request arrived as "+r.Host+".")
		}
	}
	forwarded := r.Header.Get("X-Forwarded-Host")
	host(forwarded, "Your client signed Host "+forwarded+", and a proxy replaced it with "+r.Host+".")

	if slices.Contains(base.names, "accept-encoding") && base.headers["accept-encoding"] != "identity" {
		mistakes = append(mistakes, mistake{"Your client signed Accept-Encoding: identity, and a proxy changed it.",
			func(p *parts) { p.headers["accept-encoding"] = "identity" }})
	}

	for _, m := range mistakes {
		p := base
		p.headers = maps.Clone(base.headers)
		m.apply(&p)
		if matches(secret, p) {
			return m.hint
		}
	}
	return "None of the common mistakes reproduces your signature, so S3Tap cannot tell why. Compare CanonicalRequest and StringToSign with the ones your client built: the first line that differs is what changed after signing. If both are identical, the secret key is wrong."
}

// plusQuery is canonicalQuery with the form encoding of spaces.
func plusQuery(q url.Values) string {
	return strings.ReplaceAll(canonicalQuery(q), "%20", "+")
}

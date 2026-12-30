package tap

import (
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// cors answers browser preflights and rejects web pages that are not local.
// The default credentials are public, so without this any site the developer
// visits could sign requests and read the data.
func cors(next http.Handler, extra []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A website can point its own name at 127.0.0.1 (DNS rebinding). Its
		// same-origin GETs carry no Origin header, so check Host too.
		if !allowedHost(r.Host, extra) {
			reject(w, http.StatusForbidden, &authError{Code: "AccessDenied", Message: "Host " + r.Host + " is not allowed. If a proxy of yours sends it, start S3Tap with -cors-origin http://" + r.Host})
			return
		}
		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		if !localOrigin(origin) && !slices.Contains(extra, origin) {
			reject(w, http.StatusForbidden, &authError{Code: "AccessDenied", Message: "Origin " + origin + " is not allowed. Start S3Tap with -cors-origin " + origin})
			return
		}
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Expose-Headers", "ETag, x-amz-request-id, x-amz-version-id")
		h.Add("Vary", "Origin")
		asked := r.Header.Get("Access-Control-Request-Method")
		if r.Method == http.MethodOptions && asked != "" {
			h.Set("Access-Control-Allow-Methods", "GET, HEAD, PUT, POST, DELETE")
			h.Set("Access-Control-Allow-Headers", r.Header.Get("Access-Control-Request-Headers"))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func allowedHost(hostport string, extra []string) bool {
	u := url.URL{Host: hostport}
	name := u.Hostname()
	if name == "host.docker.internal" || localName(name) {
		return true
	}
	return slices.ContainsFunc(extra, func(origin string) bool {
		o, err := url.Parse(origin)
		return err == nil && o.Hostname() == name
	})
}

func localName(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || net.ParseIP(host).IsLoopback()
}

func localOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return localName(u.Hostname())
}

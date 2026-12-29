package main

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

func localOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || net.ParseIP(host).IsLoopback()
}

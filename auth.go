package main

import (
	"io"
	"log"
	"net/http"
)

func requireSignature(next http.Handler, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if verify(r, secret) {
			next.ServeHTTP(w, r)
			return
		}
		log.Printf("signature mismatch, canonical request:\n%s", canonicalRequest(r))
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, "<Error><Code>SignatureDoesNotMatch</Code></Error>")
	})
}

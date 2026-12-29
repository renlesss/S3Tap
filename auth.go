package main

import (
	"encoding/xml"
	"log"
	"net/http"
)

func requireSignature(next http.Handler, accessKey, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, fail := verify(r, accessKey, secret)
		if fail == nil {
			cleanup, bodyFail := checkBody(r, s)
			defer cleanup()
			fail = bodyFail
		}
		if fail != nil {
			reject(w, statusFor(fail.Code), fail)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func reject(w http.ResponseWriter, status int, e *authError) {
	if rec, ok := w.(*recorder); ok {
		rec.failure = e
	}
	log.Printf("%s: %s", e.Code, e.Message)
	if e.Hint != "" {
		log.Printf("hint: %s", e.Hint)
	}
	if e.CanonicalRequest != "" {
		log.Printf("--- canonical request:\n%s\n--- string to sign:\n%s", e.CanonicalRequest, e.StringToSign)
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	xml.NewEncoder(w).Encode(struct {
		XMLName xml.Name `xml:"Error"`
		authError
	}{authError: *e})
}

// statusFor matches the HTTP status AWS uses for each error code.
func statusFor(code string) int {
	switch code {
	case "IncompleteBody", "InvalidRequest", "XAmzContentSHA256Mismatch", "AuthorizationHeaderMalformed", "AuthorizationQueryParametersError":
		return http.StatusBadRequest
	case "InternalError":
		return http.StatusInternalServerError
	}
	return http.StatusForbidden
}

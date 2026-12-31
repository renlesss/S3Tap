package tap

import (
	"encoding/xml"
	"log"
	"net/http"
	"strings"
)

func requireSignature(next http.Handler, accessKey, secret, region string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.Header.Get("Authorization") == "" &&
			strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			reject(w, http.StatusNotImplemented, &authError{Code: "NotImplemented",
				Message: "Presigned POST (browser form upload) is not supported.",
				Hint:    "Use a presigned PUT URL instead."})
			return
		}
		s, fail := verify(r, accessKey, secret)
		if fail == nil && region != "" {
			if parts := strings.Split(s.scope, "/"); parts[1] != region {
				fail = &authError{Code: "AuthorizationHeaderMalformed",
					Message: "The request is signed for region " + parts[1] + ".",
					Hint:    "S3Tap was started with -region " + region + ". Set the same region in your client."}
			}
		}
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
		log.Printf("--- canonical request:\n%s\n--- string to sign:\n%s", redacted(e).CanonicalRequest, e.StringToSign)
	}
	// Most clients print only Message, so the hint has to be part of it.
	body := *e
	if body.Hint != "" {
		body.Message += " Hint: " + body.Hint
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	xml.NewEncoder(w).Encode(struct {
		XMLName xml.Name `xml:"Error"`
		authError
	}{authError: body})
}

// statusFor matches the HTTP status AWS uses for each error code.
func statusFor(code string) int {
	switch code {
	case "BadDigest", "IncompleteBody", "InvalidRequest", "XAmzContentSHA256Mismatch", "AuthorizationHeaderMalformed", "AuthorizationQueryParametersError":
		return http.StatusBadRequest
	case "NotImplemented":
		return http.StatusNotImplemented
	case "InternalError":
		return http.StatusInternalServerError
	}
	return http.StatusForbidden
}

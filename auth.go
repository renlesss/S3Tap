package main

import (
	"encoding/xml"
	"log"
	"net/http"
)

// signatureError is the XML body sent with a rejected request.
type signatureError struct {
	XMLName          xml.Name `xml:"Error"`
	Code             string
	Message          string
	StringToSign     string
	CanonicalRequest string
}

func requireSignature(next http.Handler, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok, stringToSign := verify(r, secret)
		if ok {
			next.ServeHTTP(w, r)
			return
		}
		canonical := canonicalRequest(r)
		log.Printf("signature mismatch\n--- canonical request:\n%s\n--- string to sign:\n%s", canonical, stringToSign)
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		xml.NewEncoder(w).Encode(signatureError{
			Code:             "SignatureDoesNotMatch",
			Message:          "The request signature does not match the one S3Tap calculated.",
			StringToSign:     stringToSign,
			CanonicalRequest: canonical,
		})
	})
}

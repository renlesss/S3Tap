package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

// verify reports whether the request was signed with secret.
func verify(r *http.Request, secret string) (ok bool, stringToSign string) {
	auth := r.Header.Get("Authorization")

	// Credential=KEY/date/region/service/aws4_request
	_, rest, found := strings.Cut(auth, "Credential=")
	if !found {
		return false, ""
	}
	credential, _, _ := strings.Cut(rest, ",")
	_, scope, _ := strings.Cut(credential, "/")
	parts := strings.Split(scope, "/")
	if len(parts) != 4 {
		return false, ""
	}

	_, got, found := strings.Cut(auth, "Signature=")
	if !found {
		return false, ""
	}

	hash := sha256.Sum256([]byte(canonicalRequest(r)))
	stringToSign = "AWS4-HMAC-SHA256\n" +
		r.Header.Get("X-Amz-Date") + "\n" +
		scope + "\n" +
		hex.EncodeToString(hash[:])

	// The signing key is derived from date, region, service, "aws4_request".
	key := []byte("AWS4" + secret)
	for _, part := range parts {
		key = sign(key, part)
	}
	want := hex.EncodeToString(sign(key, stringToSign))
	return hmac.Equal([]byte(want), []byte(got)), stringToSign
}

func sign(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

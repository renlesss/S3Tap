package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxSkew = 15 * time.Minute

type authError struct {
	Code, Message, StringToSign, CanonicalRequest string
}

// signing holds what chunk verification needs after the headers pass.
type signing struct {
	key                    []byte
	date, scope, signature string
}

func verify(r *http.Request, accessKey, secret string) (*signing, *authError) {
	fail := func(code, msg string) (*signing, *authError) {
		return nil, &authError{Code: code, Message: msg}
	}
	q := r.URL.Query()
	presigned := q.Has("X-Amz-Signature")
	credential, signature, date := q.Get("X-Amz-Credential"), q.Get("X-Amz-Signature"), q.Get("X-Amz-Date")
	if !presigned {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			return fail("AccessDenied", "The request is not signed: no Authorization header or presigned query.")
		}
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
			return fail("AccessDenied", "Only Signature Version 4 (AWS4-HMAC-SHA256) is supported.")
		}
		credential, signature, date = authField(auth, "Credential="), authField(auth, "Signature="), r.Header.Get("X-Amz-Date")
	}
	id, scope, _ := strings.Cut(credential, "/")
	parts := strings.Split(scope, "/")
	if len(parts) != 4 {
		return fail("AuthorizationHeaderMalformed", "Credential must be KEY/date/region/s3/aws4_request.")
	}
	if id != accessKey {
		return fail("InvalidAccessKeyId", "Unknown access key "+strconv.Quote(id)+". S3Tap expects the value of -access-key.")
	}
	signed, err := time.Parse("20060102T150405Z", date)
	if err != nil || !strings.HasPrefix(date, parts[0]) {
		return fail("AccessDenied", "X-Amz-Date is missing, malformed, or differs from the credential date.")
	}
	age := time.Since(signed)
	if presigned {
		secs, err := strconv.Atoi(q.Get("X-Amz-Expires"))
		if err != nil || secs < 1 || secs > 604800 {
			return fail("AuthorizationQueryParametersError", "X-Amz-Expires must be between 1 and 604800.")
		}
		if age > time.Duration(secs)*time.Second {
			return fail("AccessDenied", "Request has expired: presigned URL is past X-Amz-Expires.")
		}
		if age < -maxSkew {
			return fail("RequestTimeTooSkewed", "Presigned URL is dated in the future. Check the client clock.")
		}
	} else if age.Abs() > maxSkew {
		return fail("RequestTimeTooSkewed", "Client and server clocks differ by "+age.Round(time.Second).String()+".")
	}

	canonical := canonicalRequest(r)
	hash := sha256.Sum256([]byte(canonical))
	stringToSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(hash[:])
	key := []byte("AWS4" + secret)
	for _, part := range parts {
		key = sign(key, part)
	}
	if !hmac.Equal([]byte(hex.EncodeToString(sign(key, stringToSign))), []byte(signature)) {
		return nil, &authError{"SignatureDoesNotMatch", "Signature differs. Compare these with your client's; if they match, the secret key is wrong.", stringToSign, canonical}
	}
	return &signing{key, date, scope, signature}, nil
}

func authField(auth, name string) string {
	_, rest, _ := strings.Cut(auth, name)
	value, _, _ := strings.Cut(rest, ",")
	return value
}

func sign(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

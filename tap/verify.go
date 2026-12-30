package tap

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxSkew = 15 * time.Minute

type authError struct {
	Code, Message, Hint, StringToSign, CanonicalRequest string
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
			if q.Has("AWSAccessKeyId") {
				return fail("AccessDenied", "This presigned URL uses Signature Version 2, which is not supported. Set your client to SigV4 (AWS CLI: aws configure set default.s3.signature_version s3v4; boto3: Config(signature_version=\"s3v4\")).")
			}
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
			expired := age - time.Duration(secs)*time.Second
			return nil, &authError{Code: "AccessDenied", Message: "Request has expired: presigned URL is past X-Amz-Expires.",
				Hint: "The link lived " + strconv.Itoa(secs) + " seconds and expired " + expired.Round(time.Second).String() + " ago. Generate a new one."}
		}
		if age < -maxSkew {
			return fail("RequestTimeTooSkewed", "Presigned URL is dated in the future. Check the client clock.")
		}
	} else if age.Abs() > maxSkew {
		return nil, &authError{Code: "RequestTimeTooSkewed", Message: "Client and server clocks differ by " + age.Round(time.Second).String() + ".",
			Hint: "Sync the clock of the machine or container running your client. A reused, previously signed request also causes this."}
	}

	canonical := canonicalRequest(r)
	stringToSign := stringToSign(date, scope, canonical)
	key := signingKey(secret, scope)
	if !hmac.Equal([]byte(hex.EncodeToString(sign(key, stringToSign))), []byte(signature)) {
		return nil, &authError{
			Code:             "SignatureDoesNotMatch",
			Message:          "Signature differs. Compare these with your client's; if they match, the secret key is wrong.",
			Hint:             diagnose(r, secret, date, scope, signature),
			StringToSign:     stringToSign,
			CanonicalRequest: canonical,
		}
	}
	// Checked after the signature, so that a wrong signature is diagnosed first.
	if names := unsignedHeaders(r); len(names) > 0 {
		list := strings.Join(names, ", ")
		return nil, &authError{Code: "AccessDenied", Message: "These headers were sent but not signed: " + list + ".",
			Hint: "Add " + list + " to SignedHeaders, or create the presigned URL with them. If a proxy adds them, stop it from doing that."}
	}
	return &signing{key, date, scope, signature}, nil
}

// unsignedHeaders lists the x-amz-* headers the signature does not cover.
// Anyone holding a presigned URL could otherwise add metadata, an ACL or a copy
// source. X-Amz-Date and X-Amz-Content-Sha256 are part of what is signed even
// when SignedHeaders leaves them out.
func unsignedHeaders(r *http.Request) []string {
	signed := signedHeaders(r)
	var names []string
	for name := range r.Header {
		name = strings.ToLower(name)
		if strings.HasPrefix(name, "x-amz-") && name != "x-amz-date" && name != "x-amz-content-sha256" && !slices.Contains(signed, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func stringToSign(date, scope, canonical string) string {
	hash := sha256.Sum256([]byte(canonical))
	return "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(hash[:])
}

// signingKey derives the key from the secret and date/region/service/aws4_request.
func signingKey(secret, scope string) []byte {
	key := []byte("AWS4" + secret)
	for _, part := range strings.Split(scope, "/") {
		key = sign(key, part)
	}
	return key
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

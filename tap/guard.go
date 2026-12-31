package tap

import (
	"log"
	"net"
	"net/http"
	"strings"
)

// The storage library ignores these subresources and treats the request as a
// plain one: a PUT overwrites the object and a DELETE removes the bucket.
var unsupported = []string{
	"abac", "accelerate", "analytics", "attributes", "cors", "encryption", "intelligent-tiering",
	"inventory", "legal-hold", "lifecycle", "logging", "metadataConfiguration", "metadataTable", "metrics", "notification",
	"object-lock", "ownershipControls", "policy", "policyStatus", "publicAccessBlock",
	"renameObject", "replication", "requestPayment", "restore", "retention", "select",
	"session", "torrent", "website",
}

// guard answers clearly instead of letting a request do something else.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if bucket, ok := strings.CutSuffix(host, ".localhost"); ok {
			reject(w, http.StatusBadRequest, &authError{Code: "InvalidRequest",
				Message: "Virtual-hosted-style requests are not supported.",
				Hint:    "Your client put the bucket " + bucket + " in the host name. Turn on path-style addressing (forcePathStyle: true in JavaScript, addressing_style path in boto3)."})
			return
		}
		query := r.URL.Query()
		for _, name := range unsupported {
			if query.Has(name) {
				reject(w, http.StatusNotImplemented, &authError{Code: "NotImplemented",
					Message: "S3Tap does not support ?" + name + ". Nothing was changed."})
				return
			}
		}
		if name := protection(r); name != "" {
			reject(w, http.StatusNotImplemented, &authError{Code: "NotImplemented",
				Message: "S3Tap does not support " + name + ": it would neither encrypt nor lock the object. Nothing was changed."})
			return
		}
		if header := ignored(r); header != "" {
			reject(w, http.StatusNotImplemented, &authError{Code: "NotImplemented",
				Message: "S3Tap does not support the " + header + " header on this request. Nothing was changed."})
			return
		}
		if query.Has("acl") {
			log.Print("warning: ACLs are accepted but ignored; real S3 may behave differently")
		}
		next.ServeHTTP(w, r)
	})
}

// ignored names a header the library would drop, turning a conditional or
// partial write into an unconditional one.
func ignored(r *http.Request) string {
	var names []string
	switch r.Method {
	case http.MethodDelete:
		names = []string{"If-Match", "X-Amz-If-Match-Last-Modified-Time", "X-Amz-If-Match-Size"}
	case http.MethodPut:
		// copyPart applies the ETag conditions on a copy source.
		names = []string{"X-Amz-Write-Offset-Bytes", "X-Amz-Copy-Source-If-Modified-Since", "X-Amz-Copy-Source-If-Unmodified-Since"}
	}
	for _, name := range names {
		if r.Header.Get(name) != "" {
			return name
		}
	}
	return ""
}

// protection names an SSE-C or Object Lock setting, in a header or a presigned
// query. Accepting one would tell the caller the data is protected.
func protection(r *http.Request) string {
	for _, values := range []map[string][]string{r.Header, r.URL.Query()} {
		for name, value := range values {
			lower := strings.ToLower(name)
			if strings.Contains(lower, "server-side-encryption-customer-") || strings.HasPrefix(lower, "x-amz-object-lock-") ||
				lower == "x-amz-bucket-object-lock-enabled" && !strings.EqualFold(strings.Join(value, ""), "false") {
				return lower
			}
		}
	}
	return ""
}

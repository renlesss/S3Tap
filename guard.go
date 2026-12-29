package main

import (
	"log"
	"net"
	"net/http"
	"strings"
)

// The storage library ignores these subresources and treats the request as a
// plain one: a PUT overwrites the object and a DELETE removes the bucket.
var unsupported = []string{
	"accelerate", "analytics", "attributes", "cors", "encryption", "intelligent-tiering",
	"inventory", "legal-hold", "lifecycle", "logging", "metrics", "notification",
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
		if query.Has("acl") {
			log.Print("warning: ACLs are accepted but ignored; real S3 may behave differently")
		}
		next.ServeHTTP(w, r)
	})
}

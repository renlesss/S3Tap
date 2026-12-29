package main

import (
	"encoding/hex"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/johannesboyne/gofakes3"
)

const linkLifetime = "3600"

// edit adds upload, delete and presigned links to the UI's file API.
func edit(mux *http.ServeMux, backend gofakes3.Backend, s3Addr, accessKey, secret string) {
	handle := func(pattern string, f func(w http.ResponseWriter, r *http.Request, bucket, key string) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			// Other web pages can send requests to loopback. A custom header
			// forces a CORS preflight, which the UI never approves.
			if r.Header.Get("X-S3tap") == "" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			bucket, key := r.URL.Query().Get("bucket"), r.URL.Query().Get("key")
			// A cleaned key cannot climb out of its bucket with "..".
			if gofakes3.ValidateBucketName(bucket) != nil || key == "" || path.Clean("/"+key) != "/"+key {
				http.Error(w, "invalid bucket or key", http.StatusBadRequest)
				return
			}
			if err := f(w, r, bucket, key); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		})
	}
	handle("PUT /api/object", func(w http.ResponseWriter, r *http.Request, bucket, key string) error {
		if r.ContentLength < 0 {
			http.Error(w, "length required", http.StatusLengthRequired)
			return nil
		}
		meta := map[string]string{}
		if kind := mime.TypeByExtension(path.Ext(key)); kind != "" {
			meta["Content-Type"] = kind
		}
		_, err := backend.PutObject(bucket, key, meta, r.Body, r.ContentLength, nil)
		return err
	})
	handle("DELETE /api/object", func(w http.ResponseWriter, r *http.Request, bucket, key string) error {
		_, err := backend.DeleteObject(bucket, key)
		return err
	})
	handle("GET /api/presign", func(w http.ResponseWriter, r *http.Request, bucket, key string) error {
		writeJSON(w, presign(s3Addr, accessKey, secret, bucket, key, time.Now().UTC()))
		return nil
	})
}

// presign returns a GET URL for the object, valid for linkLifetime seconds.
func presign(s3Addr, accessKey, secret, bucket, key string, now time.Time) string {
	date := now.Format("20060102T150405Z")
	scope := date[:8] + "/us-east-1/s3/aws4_request"
	segments := strings.Split(bucket+"/"+key, "/")
	for i, s := range segments {
		segments[i] = encode(s)
	}
	objectPath := "/" + strings.Join(segments, "/")
	query := canonicalQuery(url.Values{
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {accessKey + "/" + scope},
		"X-Amz-Date":          {date},
		"X-Amz-Expires":       {linkLifetime},
		"X-Amz-SignedHeaders": {"host"},
	})
	canonical := parts{http.MethodGet, objectPath, query, "UNSIGNED-PAYLOAD", []string{"host"}, map[string]string{"host": s3Addr}}.canonical()
	signature := hex.EncodeToString(sign(signingKey(secret, scope), stringToSign(date, scope, canonical)))
	return "http://" + s3Addr + objectPath + "?" + query + "&X-Amz-Signature=" + signature
}

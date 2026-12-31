package tap

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/johannesboyne/gofakes3"
)

type deleteRequest struct {
	XMLName xml.Name `xml:"Delete"`
	Quiet   bool
	Object  []struct {
		Key                    string
		VersionId              string `xml:",omitempty"`
		ETag                   string `xml:",omitempty"`
		LastModifiedTime, Size string `xml:",omitempty"`
	}
}

// deleteConditions applies the ETag conditions of DeleteObjects, which the
// library ignores. A conditional delete runs alone among writes, so that the
// object cannot change between the check and the delete.
func deleteConditions(next http.Handler) http.Handler {
	var writes sync.RWMutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		bucket := strings.Trim(r.URL.Path, "/")
		if r.Method != http.MethodPost || !r.URL.Query().Has("delete") || strings.Contains(bucket, "/") {
			writes.RLock()
			defer writes.RUnlock()
			next.ServeHTTP(w, r)
			return
		}
		fail := func(status int, code, msg string) {
			reject(w, status, &authError{Code: code, Message: msg})
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			fail(http.StatusBadRequest, "IncompleteBody", err.Error())
			return
		}
		var in deleteRequest
		parsed := xml.Unmarshal(body, &in) == nil
		conditional := false
		for _, o := range in.Object {
			if o.LastModifiedTime != "" || o.Size != "" || o.ETag != "" && o.VersionId != "" {
				fail(http.StatusNotImplemented, "NotImplemented", "DeleteObjects conditions other than ETag on the current version are not supported. Nothing was changed.")
				return
			}
			conditional = conditional || o.ETag != ""
		}
		send := func(w http.ResponseWriter, body []byte) {
			r := r.Clone(r.Context())
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
			next.ServeHTTP(w, r)
		}
		if !parsed || !conditional { // the library reports bad XML
			writes.RLock()
			defer writes.RUnlock()
			send(w, body)
			return
		}

		writes.Lock()
		defer writes.Unlock()
		var failed []gofakes3.ErrorResult
		allowed := in.Object[:0]
		for _, o := range in.Object {
			if o.ETag != "" {
				etag, found := sourceETag(next, r, bucket, o.Key)
				if !found {
					failed = append(failed, gofakes3.ErrorResult{Key: o.Key, Code: "NoSuchKey", Message: "The object does not exist."})
					continue
				}
				if !matchETag(o.ETag, etag, false) {
					failed = append(failed, gofakes3.ErrorResult{Key: o.Key, Code: "PreconditionFailed", Message: "The ETag differs. The object was not deleted."})
					continue
				}
				o.ETag = ""
			}
			allowed = append(allowed, o)
		}
		in.Object = allowed
		var out gofakes3.MultiDeleteResult
		if len(in.Object) > 0 {
			body, err := xml.Marshal(in)
			if err != nil {
				fail(http.StatusInternalServerError, "InternalError", err.Error())
				return
			}
			res := &buffered{header: http.Header{}, status: http.StatusOK}
			send(res, body)
			if res.status != http.StatusOK || xml.Unmarshal(res.body.Bytes(), &out) != nil {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(res.status)
				w.Write(res.body.Bytes())
				return
			}
		}
		out.Error = append(out.Error, failed...)
		w.Header().Set("Content-Type", "application/xml")
		xml.NewEncoder(w).Encode(out)
	})
}

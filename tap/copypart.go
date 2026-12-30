package tap

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/johannesboyne/gofakes3"
)

// copyPart adds what the library leaves out of copies: the ETag conditions on
// the source, and UploadPartCopy, which SDKs use for large objects. A part copy
// reads the source and hands it to the library as an ordinary part.
func copyPart(next http.Handler, backend gofakes3.Backend) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source := r.Header.Get("X-Amz-Copy-Source")
		if r.Method != http.MethodPut || source == "" {
			next.ServeHTTP(w, r)
			return
		}
		fail := func(status int, code, msg string) {
			reject(w, status, &authError{Code: code, Message: msg})
		}
		match, noneMatch := r.Header.Get("X-Amz-Copy-Source-If-Match"), r.Header.Get("X-Amz-Copy-Source-If-None-Match")
		isPart := r.URL.Query().Has("uploadId")
		if !isPart && match == "" && noneMatch == "" {
			next.ServeHTTP(w, r)
			return
		}
		if strings.Contains(source, "?") {
			fail(http.StatusNotImplemented, "NotImplemented", "Copy conditions and part copies are not supported for a specific version.")
			return
		}
		source, err := url.PathUnescape(source)
		bucket, key, ok := strings.Cut(strings.TrimPrefix(source, "/"), "/")
		if err != nil || !ok {
			fail(http.StatusBadRequest, "InvalidRequest", "X-Amz-Copy-Source must be bucket/key.")
			return
		}
		if match != "" || noneMatch != "" {
			etag, found := sourceETag(next, r, bucket, key)
			same := func(want string) bool { return strings.Trim(want, `"`) == strings.Trim(etag, `"`) }
			if found && ((match != "" && !same(match)) || (noneMatch != "" && same(noneMatch))) {
				fail(http.StatusPreconditionFailed, "PreconditionFailed", "The copy source does not meet the ETag condition. Nothing was changed.")
				return
			}
		}
		if !isPart { // the library copies, and reports a missing source
			next.ServeHTTP(w, r)
			return
		}
		obj, err := backend.GetObject(bucket, key, nil)
		if err != nil {
			fail(http.StatusNotFound, "NoSuchKey", "Cannot read the copy source "+source+": "+err.Error())
			return
		}
		defer obj.Contents.Close()

		var body io.Reader = obj.Contents
		size := obj.Size
		if spec := r.Header.Get("X-Amz-Copy-Source-Range"); spec != "" {
			first, last, found := strings.Cut(strings.TrimPrefix(spec, "bytes="), "-")
			from, err1 := strconv.ParseInt(first, 10, 64)
			to, err2 := strconv.ParseInt(last, 10, 64)
			if !found || err1 != nil || err2 != nil || from < 0 || to < from || to >= obj.Size {
				fail(http.StatusBadRequest, "InvalidArgument", "X-Amz-Copy-Source-Range must be bytes=first-last inside the source.")
				return
			}
			if _, err := io.CopyN(io.Discard, body, from); err != nil {
				fail(http.StatusInternalServerError, "InternalError", err.Error())
				return
			}
			size = to - from + 1
			body = io.LimitReader(body, size)
		}

		part := r.Clone(r.Context())
		part.Body, part.ContentLength = io.NopCloser(body), size
		part.Header.Set("Content-Length", strconv.FormatInt(size, 10))
		part.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		part.Header.Del("X-Amz-Copy-Source")
		res := &buffered{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(res, part)
		if res.status != http.StatusOK {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(res.status)
			w.Write(res.body.Bytes())
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		xml.NewEncoder(w).Encode(struct {
			XMLName      xml.Name `xml:"CopyPartResult"`
			ETag         string
			LastModified string
		}{ETag: res.header.Get("ETag"), LastModified: time.Now().UTC().Format(time.RFC3339)})
	})
}

// sourceETag asks the library for the ETag a client would see.
func sourceETag(next http.Handler, r *http.Request, bucket, key string) (string, bool) {
	head := r.Clone(r.Context())
	head.Method, head.Body, head.ContentLength = http.MethodHead, http.NoBody, 0
	head.URL = &url.URL{Path: "/" + bucket + "/" + key}
	head.Header = http.Header{}
	res := &buffered{header: http.Header{}, status: http.StatusOK}
	next.ServeHTTP(res, head)
	return res.header.Get("ETag"), res.status == http.StatusOK
}

// buffered holds a response so it can be rewritten.
type buffered struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *buffered) Header() http.Header         { return b.header }
func (b *buffered) WriteHeader(code int)        { b.status = code }
func (b *buffered) Write(p []byte) (int, error) { return b.body.Write(p) }

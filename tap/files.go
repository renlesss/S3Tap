package tap

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/johannesboyne/gofakes3"
)

type file struct {
	Key  string
	Size int64
}

type listing struct {
	Folders []string
	Files   []file
}

// browse serves the file API of the web UI. Only the UI listener
// mounts it, and it sends no CORS headers, so other web pages cannot read it.
func browse(backend gofakes3.Backend, s3Addr, accessKey, secret, region string) http.Handler {
	mux := http.NewServeMux()
	edit(mux, backend, s3Addr, accessKey, secret, region)
	mux.HandleFunc("GET /api/buckets", func(w http.ResponseWriter, r *http.Request) {
		buckets, err := backend.ListBuckets()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		names := []string{}
		for _, b := range buckets {
			names = append(names, b.Name)
		}
		writeJSON(w, names)
	})
	mux.HandleFunc("GET /api/objects", func(w http.ResponseWriter, r *http.Request) {
		prefix, delimiter := r.URL.Query().Get("prefix"), "/"
		p := gofakes3.NewPrefix(&prefix, &delimiter)
		list, err := backend.ListBucket(r.URL.Query().Get("bucket"), &p, gofakes3.ListBucketPage{})
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		out := listing{Folders: []string{}, Files: []file{}}
		for _, c := range list.CommonPrefixes {
			out.Folders = append(out.Folders, c.Prefix)
		}
		for _, c := range list.Contents {
			out.Files = append(out.Files, file{c.Key, c.Size})
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /api/download", func(w http.ResponseWriter, r *http.Request) {
		bucket, key := r.URL.Query().Get("bucket"), r.URL.Query().Get("key")
		if gofakes3.ValidateBucketName(bucket) != nil || strings.HasSuffix(key, "/") {
			http.NotFound(w, r)
			return
		}
		obj, err := backend.GetObject(bucket, key, nil)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer obj.Contents.Close()
		// Always a download: a stored HTML file must not run on the UI origin.
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(key)}))
		h.Set("Content-Length", strconv.FormatInt(obj.Size, 10))
		io.Copy(w, obj.Contents)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// pointToUI tells someone who opened the S3 port in a browser where the UI is.
func pointToUI(next http.Handler, uiAddr string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if uiAddr != "" && r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "" &&
			r.Header.Get("Authorization") == "" && strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, "This is the S3 API port, meant for SDKs and tools.\nOpen the web UI at http://"+uiAddr+"\n")
			return
		}
		next.ServeHTTP(w, r)
	})
}

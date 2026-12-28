// Command s3tap is a local S3-compatible server for development that logs every request.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3afero"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9000", "listen address")
	data := flag.String("data", "./s3tap-data", "data directory")
	flag.Parse()

	fs, err := s3afero.FsPath(*data, s3afero.FsPathCreateAll)
	if err != nil {
		log.Fatalf("data directory: %v", err)
	}
	backend, err := s3afero.MultiBucket(fs)
	if err != nil {
		log.Fatalf("storage: %v", err)
	}

	log.Printf("S3Tap on http://%s (data: %s)", *addr, *data)
	log.Print("warning: signatures are NOT verified yet; local development only")
	log.Fatal(http.ListenAndServe(*addr, logRequests(gofakes3.New(backend).Server())))
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// logRequests prints method, path, status, request size and duration.
// Query strings are left out: presigned URLs carry credentials in them.
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("canonical:\n%s", canonicalRequest(r))
		log.Printf("signature ok: %v", verify(r, "test"))
		start := time.Now()
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		log.Printf("%-6s %s %d in=%dB %s", r.Method, r.URL.EscapedPath(), rec.status,
			max(r.ContentLength, 0), time.Since(start).Round(time.Microsecond))
	})
}

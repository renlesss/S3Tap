// Command s3tap is a local S3-compatible server that explains rejected requests.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"strings"

	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3afero"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9000", "S3 listen address (loopback only)")
	uiAddr := flag.String("ui", "127.0.0.1:9001", "inspector address (loopback only, empty to disable)")
	data := flag.String("data", "./s3tap-data", "data directory")
	accessKey := flag.String("access-key", "test", "access key")
	secret := flag.String("secret-key", "test", "secret key")
	latency := flag.Duration("latency", 0, "delay added to every request, e.g. 500ms")
	failRate := flag.Float64("fail-rate", 0, "share of requests to fail with 503, 0 to 1")
	buckets := flag.String("bucket", "", "buckets to create at startup, comma separated")
	origins := flag.String("cors-origin", "", "extra web origins allowed to call S3Tap, comma separated (localhost is always allowed)")
	flag.Parse()

	if !isLoopback(*addr) || (*uiAddr != "" && !isLoopback(*uiAddr)) {
		log.Fatalf("-addr %q, -ui %q: S3Tap only listens on loopback addresses", *addr, *uiAddr)
	}
	fs, err := s3afero.FsPath(*data, s3afero.FsPathCreateAll)
	if err != nil {
		log.Fatalf("data directory: %v", err)
	}
	backend, err := s3afero.MultiBucket(fs)
	if err != nil {
		log.Fatalf("storage: %v", err)
	}

	for _, name := range list(*buckets) {
		exists, err := backend.BucketExists(name)
		if err == nil && !exists {
			err = backend.CreateBucket(name)
		}
		if err != nil {
			log.Fatalf("bucket %q: %v", name, err)
		}
	}

	in := &inspector{}
	s3 := requireSignature(guard(gofakes3.New(backend).Server()), *accessKey, *secret)
	if *uiAddr != "" {
		log.Printf("web UI on http://%s", *uiAddr)
		go func() { log.Fatal(http.ListenAndServe(*uiAddr, in.ui(browse(backend, *addr, *accessKey, *secret)))) }()
	}
	log.Printf("S3Tap on http://%s (data: %s)", *addr, *data)
	log.Fatal(http.ListenAndServe(*addr, in.wrap(cors(chaos(pointToUI(s3, *uiAddr), *latency, *failRate), list(*origins)))))
}

// isLoopback reports whether addr is host:port on this machine only.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && (host == "localhost" || net.ParseIP(host).IsLoopback())
}

// list splits a comma separated flag, skipping empty items.
func list(value string) []string {
	return strings.FieldsFunc(value, func(c rune) bool { return c == ',' || c == ' ' })
}

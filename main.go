// Command s3tap is a local S3-compatible server that explains rejected requests.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"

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
	flag.Parse()

	for _, a := range []string{*addr, *uiAddr} {
		host, _, err := net.SplitHostPort(a)
		if a != "" && (err != nil || (host != "localhost" && !net.ParseIP(host).IsLoopback())) {
			log.Fatalf("%q: S3Tap only listens on loopback addresses", a)
		}
	}
	fs, err := s3afero.FsPath(*data, s3afero.FsPathCreateAll)
	if err != nil {
		log.Fatalf("data directory: %v", err)
	}
	backend, err := s3afero.MultiBucket(fs)
	if err != nil {
		log.Fatalf("storage: %v", err)
	}

	in := &inspector{}
	s3 := requireSignature(gofakes3.New(backend).Server(), *accessKey, *secret)
	if *uiAddr != "" {
		log.Printf("inspector on http://%s", *uiAddr)
		go func() { log.Fatal(http.ListenAndServe(*uiAddr, in.ui())) }()
	}
	log.Printf("S3Tap on http://%s (data: %s)", *addr, *data)
	log.Fatal(http.ListenAndServe(*addr, in.wrap(chaos(s3, *latency, *failRate))))
}

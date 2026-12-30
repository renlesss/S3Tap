// Command s3tap is a local S3-compatible server that explains rejected requests.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"strings"

	"github.com/renlesss/S3Tap/tap"
)

func main() {
	var o tap.Options
	flag.StringVar(&o.S3Addr, "addr", "127.0.0.1:9000", "S3 listen address (loopback only)")
	flag.StringVar(&o.UIAddr, "ui", "127.0.0.1:9001", "web UI address (loopback only, empty to disable)")
	flag.StringVar(&o.Data, "data", "./s3tap-data", "data directory")
	memory := flag.Bool("memory", false, "keep objects in memory, nothing is written to -data")
	flag.StringVar(&o.AccessKey, "access-key", "test", "access key")
	flag.StringVar(&o.SecretKey, "secret-key", "test", "secret key")
	flag.StringVar(&o.Region, "region", "", "refuse requests signed for another region (empty accepts any)")
	flag.DurationVar(&o.Latency, "latency", 0, "delay added to every request, e.g. 500ms")
	flag.Float64Var(&o.FailRate, "fail-rate", 0, "share of requests to fail with 503, 0 to 1")
	flag.StringVar(&o.FailMatch, "fail-match", "", `only fail requests matching this regexp on "METHOD /path?query"`)
	buckets := flag.String("bucket", "", "buckets to create at startup, comma separated")
	origins := flag.String("cors-origin", "", "extra web origins allowed to call S3Tap, comma separated (localhost is always allowed)")
	flag.Parse()

	if !isLoopback(o.S3Addr) || (o.UIAddr != "" && !isLoopback(o.UIAddr)) {
		log.Fatalf("-addr %q, -ui %q: S3Tap only listens on loopback addresses", o.S3Addr, o.UIAddr)
	}
	o.Buckets, o.CORSOrigins = list(*buckets), list(*origins)
	where := o.Data
	if *memory {
		o.Data, where = "", "memory"
	} else if o.Data == "" {
		log.Fatal("-data is empty; use -memory to keep objects in memory")
	}
	server, err := tap.New(o)
	if err != nil {
		log.Fatal(err)
	}
	if o.UIAddr != "" {
		log.Printf("web UI on http://%s", o.UIAddr)
		go func() { log.Fatal(http.ListenAndServe(o.UIAddr, server.UI())) }()
	}
	log.Printf("S3Tap on http://%s (data: %s)", o.S3Addr, where)
	log.Fatal(http.ListenAndServe(o.S3Addr, server.S3()))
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

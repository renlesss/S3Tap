package tap

import (
	_ "embed"
	"encoding/json"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var page []byte

type entry struct {
	Time, Method, Path string
	Status             int
	Bytes              int64
	Millis             float64
	Error              *authError `json:",omitempty"`
	Curl               string
}

type inspector struct {
	mu      sync.Mutex
	entries []entry
	region  string
}

type recorder struct {
	http.ResponseWriter
	status  int
	failure *authError
}

func (r *recorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// wrap logs and records each request. Signatures and credentials are not kept
// in the curl command.
func (in *inspector) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, size := time.Now(), max(r.ContentLength, 0)
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		curl := curlCommand(r, in.region) // before handlers rewrite the headers
		next.ServeHTTP(rec, r)
		took := time.Since(start)
		log.Printf("%-6s %s %d in=%dB %s", r.Method, r.URL.EscapedPath(), rec.status, size, took.Round(time.Microsecond))
		in.mu.Lock()
		defer in.mu.Unlock()
		in.entries = append(in.entries, entry{start.Format("15:04:05"), r.Method, r.URL.EscapedPath(), rec.status, size, float64(took.Microseconds()) / 1000, redacted(rec.failure), curl})
		if len(in.entries) > 200 {
			in.entries = in.entries[1:]
		}
	})
}

func (in *inspector) ui(files http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject other host names so a website cannot reach this via DNS rebinding.
		host, _, _ := net.SplitHostPort(r.Host)
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/requests" {
			files.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/api/requests" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
			return
		}
		in.mu.Lock()
		defer in.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(in.entries)
	})
}

// chaos delays every request and fails a share of them.
func chaos(next http.Handler, latency time.Duration, rate float64, match *regexp.Regexp) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(latency)
		if (match == nil || match.MatchString(r.Method+" "+r.URL.RequestURI())) && rand.Float64() < rate {
			reject(w, http.StatusServiceUnavailable, &authError{Code: "SlowDown", Message: "Simulated failure (-fail-rate or -fail-match)."})
			return
		}
		next.ServeHTTP(w, r)
	})
}

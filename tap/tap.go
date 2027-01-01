// Package tap is S3Tap as a library: a local S3-compatible server that
// explains rejected requests. Use it in tests with net/http/httptest.
package tap

import (
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3afero"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
)

// Options configures a Server. The zero value keeps objects in memory and
// accepts the credentials test/test.
type Options struct {
	Data                 string // storage directory; empty keeps everything in memory
	AccessKey, SecretKey string // default "test"
	Region               string // if set, refuse requests signed for another region
	Buckets              []string
	CORSOrigins          []string // browser origins allowed besides localhost
	Latency              time.Duration
	FailRate             float64 // share of requests failed with 503, 0 to 1
	FailMatch            string  // regexp on "METHOD /path?query"; alone it fails every match
	S3Addr, UIAddr       string  // listen addresses, used for links shown by the web UI
}

// Server is a configured S3Tap.
type Server struct {
	s3, ui http.Handler
	log    *inspector
}

// Request is one request the server handled.
type Request struct {
	Method, Path    string
	Status          int
	ErrorCode, Hint string
}

// New prepares the storage and handlers.
func New(o Options) (*Server, error) {
	if o.AccessKey == "" {
		o.AccessKey = "test"
	}
	if o.SecretKey == "" {
		o.SecretKey = "test"
	}
	if o.S3Addr == "" {
		o.S3Addr = "127.0.0.1:9000"
	}
	if !(o.FailRate >= 0 && o.FailRate <= 1) {
		return nil, fmt.Errorf("fail rate %v is not between 0 and 1", o.FailRate)
	}
	var match *regexp.Regexp
	if o.FailMatch != "" {
		var err error
		if match, err = regexp.Compile(o.FailMatch); err != nil {
			return nil, fmt.Errorf("fail match: %w", err)
		}
		if o.FailRate == 0 {
			o.FailRate = 1
		}
	}
	backend, err := storage(o.Data)
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	for _, name := range o.Buckets {
		if err := gofakes3.ValidateBucketName(name); err != nil {
			return nil, fmt.Errorf("bucket %q: %w", name, err)
		}
		exists, err := backend.BucketExists(name)
		if err == nil && !exists {
			err = backend.CreateBucket(name)
		}
		if err != nil {
			return nil, fmt.Errorf("bucket %q: %w", name, err)
		}
	}

	in := &inspector{region: o.Region}
	s3 := requireSignature(guard(deleteConditions(copyPart(conditions(dropSecrets(emptyUploads(gofakes3.New(backend).Server(), backend))), backend))), o.AccessKey, o.SecretKey, o.Region)
	s3 = chaos(pointToUI(s3, o.UIAddr), o.Latency, o.FailRate, match)
	return &Server{
		s3:  in.wrap(cors(s3, slices.Clone(o.CORSOrigins))),
		ui:  in.ui(browse(backend, o.S3Addr, o.AccessKey, o.SecretKey, o.Region)),
		log: in,
	}, nil
}

func storage(dir string) (gofakes3.Backend, error) {
	if dir == "" {
		return s3mem.New(), nil
	}
	fs, err := s3afero.FsPath(dir, s3afero.FsPathCreateAll)
	if err != nil {
		return nil, err
	}
	backend, err := s3afero.MultiBucket(fs)
	if err != nil {
		return nil, err
	}
	// MultiBucket keeps object files under "buckets" in the data directory.
	return &disk{MultiBucketBackend: backend, root: filepath.Join(dir, "buckets")}, nil
}

// S3 is the handler for the S3 API.
func (s *Server) S3() http.Handler { return s.s3 }

// UI is the handler for the web UI. It has no login: serve it on loopback only.
func (s *Server) UI() http.Handler { return s.ui }

// Requests returns the latest requests (at most 200), oldest first.
func (s *Server) Requests() []Request {
	s.log.mu.Lock()
	defer s.log.mu.Unlock()
	var out []Request
	for _, e := range s.log.entries {
		r := Request{Method: e.Method, Path: e.Path, Status: e.Status}
		if e.Error != nil {
			r.ErrorCode, r.Hint = e.Error.Code, e.Error.Hint
		}
		out = append(out, r)
	}
	return out
}

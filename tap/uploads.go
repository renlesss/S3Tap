package tap

import (
	"bytes"
	"encoding/xml"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/johannesboyne/gofakes3"
)

// uploadList is what S3 answers when a bucket has no upload in flight.
type uploadList struct {
	XMLName        xml.Name `xml:"ListMultipartUploadsResult"`
	Xmlns          string   `xml:"xmlns,attr"`
	Bucket         string   `xml:"Bucket"`
	KeyMarker      string   `xml:"KeyMarker,omitempty"`
	UploadIDMarker string   `xml:"UploadIdMarker,omitempty"`
	MaxUploads     int64    `xml:"MaxUploads"`
	Delimiter      string   `xml:"Delimiter,omitempty"`
	Prefix         string   `xml:"Prefix,omitempty"`
	IsTruncated    bool     `xml:"IsTruncated"`
}

// heldResponse holds a response long enough to decide whether to replace it.
type heldResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (p *heldResponse) Header() http.Header { return p.header }

func (p *heldResponse) WriteHeader(status int) {
	if p.status == 0 {
		p.status = status
	}
}

func (p *heldResponse) Write(data []byte) (int, error) {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	return p.body.Write(data)
}

// send passes the held response on, unchanged.
func (p *heldResponse) send(w http.ResponseWriter) {
	for name, values := range p.header {
		w.Header()[name] = values
	}
	if p.status != 0 {
		w.WriteHeader(p.status)
	}
	w.Write(p.body.Bytes())
}

// emptyUploads answers ListMultipartUploads for a bucket that has no upload.
// The library keeps the uploads of each bucket apart and reports a bucket it
// has never seen an upload for as NoSuchUpload, while S3 returns an empty list.
func emptyUploads(next http.Handler, backend gofakes3.Backend) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !r.URL.Query().Has("uploads") || !bucketOnly(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		held := &heldResponse{header: http.Header{}}
		next.ServeHTTP(held, r)
		if held.status != http.StatusNotFound || !strings.Contains(held.body.String(), "<Code>NoSuchUpload</Code>") {
			held.send(w)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		exists, err := backend.BucketExists(name)
		if err != nil {
			held.send(w)
			return
		}
		if !exists {
			reject(w, http.StatusNotFound, &authError{Code: "NoSuchBucket",
				Message: "The bucket " + name + " does not exist."})
			return
		}
		query := r.URL.Query()
		prefix, delimiter := query.Get("prefix"), query.Get("delimiter")
		maxUploads := int64(gofakes3.DefaultMaxUploads)
		if raw := query.Get("max-uploads"); raw != "" {
			if value, err := strconv.ParseInt(raw, 10, 64); err == nil && value > 0 {
				maxUploads = min(value, gofakes3.MaxUploadsLimit)
			}
		}
		result := uploadList{
			Xmlns:          "http://s3.amazonaws.com/doc/2006-03-01/",
			Bucket:         name,
			KeyMarker:      query.Get("key-marker"),
			UploadIDMarker: query.Get("upload-id-marker"),
			MaxUploads:     maxUploads,
			Delimiter:      delimiter,
			Prefix:         prefix,
		}
		w.Header().Set("Content-Type", "application/xml")
		if err := xml.NewEncoder(w).Encode(result); err != nil {
			log.Print("uploads: " + err.Error())
		}
	})
}

// bucketOnly reports whether the path names a bucket and not an object in it.
func bucketOnly(path string) bool {
	name := strings.TrimPrefix(path, "/")
	return name != "" && !strings.Contains(name, "/")
}

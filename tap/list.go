package tap

import (
	"encoding/xml"
	"log"
	"net/http"
	"strings"

	"github.com/johannesboyne/gofakes3"
)

// listParams are the query parameters of ListObjects and ListObjectsV2. A
// request with any other parameter is not a plain listing.
var listParams = map[string]bool{
	"list-type": true, "prefix": true, "delimiter": true, "marker": true,
	"max-keys": true, "encoding-type": true, "continuation-token": true,
	"start-after": true, "fetch-owner": true,
}

// listResult is the part of a listing that is left when no key fits.
type listResult struct {
	XMLName           xml.Name `xml:"ListBucketResult"`
	Xmlns             string   `xml:"xmlns,attr"`
	Name              string   `xml:"Name"`
	Prefix            string   `xml:"Prefix"`
	Marker            string   `xml:"Marker,omitempty"`
	Delimiter         string   `xml:"Delimiter,omitempty"`
	MaxKeys           int64    `xml:"MaxKeys"`
	KeyCount          *int64   `xml:"KeyCount,omitempty"`
	IsTruncated       bool     `xml:"IsTruncated"`
	ContinuationToken string   `xml:"ContinuationToken,omitempty"`
	StartAfter        string   `xml:"StartAfter,omitempty"`
	EncodingType      string   `xml:"EncodingType,omitempty"`
}

// zeroKeys answers a listing that asks for no keys. The storage library reads
// max-keys=0 as "no limit" and returns every key, while S3 returns none.
func zeroKeys(next http.Handler, backend gofakes3.Backend) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("max-keys") != "0" || !bucketListing(r) {
			next.ServeHTTP(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		exists, err := backend.BucketExists(name)
		if err != nil {
			// Let the library explain the failure in its own words.
			next.ServeHTTP(w, r)
			return
		}
		if !exists {
			reject(w, http.StatusNotFound, &authError{Code: "NoSuchBucket",
				Message: "The bucket " + name + " does not exist."})
			return
		}
		query := r.URL.Query()
		result := listResult{
			Xmlns:        "http://s3.amazonaws.com/doc/2006-03-01/",
			Name:         name,
			Prefix:       query.Get("prefix"),
			Marker:       query.Get("marker"),
			Delimiter:    query.Get("delimiter"),
			EncodingType: query.Get("encoding-type"),
		}
		if query.Get("list-type") == "2" {
			var count int64
			result.KeyCount = &count
			result.ContinuationToken = query.Get("continuation-token")
			result.StartAfter = query.Get("start-after")
		}
		w.Header().Set("Content-Type", "application/xml")
		if err := xml.NewEncoder(w).Encode(result); err != nil {
			log.Print("list: " + err.Error())
		}
	})
}

// bucketListing reports whether the request lists one bucket, with ListObjects
// or ListObjectsV2, rather than another part of the bucket.
func bucketListing(r *http.Request) bool {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" || strings.Contains(name, "/") {
		return false
	}
	for param := range r.URL.Query() {
		if !listParams[param] {
			return false
		}
	}
	switch r.URL.Query().Get("list-type") {
	case "", "2":
		return true
	}
	return false
}

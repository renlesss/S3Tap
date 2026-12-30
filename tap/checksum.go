package tap

import (
	"encoding/base64"
	"hash"
	"net/http"
	"strings"

	"github.com/johannesboyne/gofakes3"
)

// checksum is one x-amz-checksum-* value the client claims for the body.
type checksum struct {
	name, want string
	trailer    bool // the value follows the body
	hash       hash.Hash
}

func (c *checksum) verify() *authError {
	got := base64.StdEncoding.EncodeToString(c.hash.Sum(nil))
	if c.want == "" {
		return &authError{Code: "InvalidRequest", Message: "X-Amz-Trailer announced " + c.name + " but the body does not end with it."}
	}
	if got != c.want {
		return &authError{Code: "BadDigest", Message: "The body has " + c.name + " " + got + " but the request says " + c.want + ".",
			Hint: "The body changed after the checksum was computed, or the checksum was computed over something else."}
	}
	return nil
}

// bodyChecksums lists the checksums to compute, from headers and X-Amz-Trailer.
func bodyChecksums(r *http.Request) ([]*checksum, *authError) {
	// On CompleteMultipartUpload they describe the whole object, not this body,
	// and a copy has no body.
	if (r.Method == http.MethodPost && r.URL.Query().Has("uploadId")) || r.Header.Get("X-Amz-Copy-Source") != "" {
		return nil, nil
	}
	var sums []*checksum
	add := func(name, value string, trailer bool) *authError {
		h := gofakes3.NewChecksumHash(name)
		if h == nil {
			return &authError{Code: "NotImplemented", Message: "S3Tap cannot verify " + name + ". Nothing was changed."}
		}
		sums = append(sums, &checksum{name, value, trailer, h})
		return nil
	}
	for name, values := range r.Header {
		name = strings.ToLower(name)
		switch name {
		case "x-amz-checksum-algorithm", "x-amz-checksum-mode", "x-amz-checksum-type":
			continue
		}
		if strings.HasPrefix(name, "x-amz-checksum-") {
			if fail := add(name, strings.Join(values, ","), false); fail != nil {
				return nil, fail
			}
		}
	}
	for _, name := range strings.Split(r.Header.Get("X-Amz-Trailer"), ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if strings.HasPrefix(name, "x-amz-checksum-") {
			if fail := add(name, "", true); fail != nil {
				return nil, fail
			}
		}
	}
	return sums, nil
}

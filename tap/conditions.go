package tap

import (
	"net/http"
	"strings"
)

var readConditions = []string{"If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"}

// conditions applies the If-* headers of GetObject and HeadObject. The library
// ignores some and gets the precedence of the others wrong, so they are taken
// off the request and checked against the headers of its response.
func conditions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked := http.Header{}
		for _, name := range readConditions {
			if v := r.Header.Values(name); len(v) > 0 {
				asked.Set(name, strings.Join(v, ","))
			}
		}
		if (r.Method != http.MethodGet && r.Method != http.MethodHead) || len(asked) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		r = r.Clone(r.Context())
		for _, name := range readConditions {
			r.Header.Del(name)
		}
		c := &conditional{ResponseWriter: w, asked: asked}
		next.ServeHTTP(c, r)
		if !c.decided { // a HEAD response may write nothing
			c.WriteHeader(http.StatusOK)
		}
	})
}

// conditional replaces a successful object response when a condition fails.
type conditional struct {
	http.ResponseWriter
	asked            http.Header
	decided, dropped bool
}

func (c *conditional) WriteHeader(status int) {
	if c.decided {
		return
	}
	c.decided = true
	h := c.Header()
	// Only objects have an ETag header; errors and listings pass through.
	if (status == http.StatusOK || status == http.StatusPartialContent) && h.Get("ETag") != "" {
		status = evaluate(c.asked, h, status)
	}
	switch status {
	case http.StatusNotModified, http.StatusPreconditionFailed:
		c.dropped = true
		for _, name := range []string{"Content-Length", "Content-Range", "Content-Encoding", "Content-Disposition", "Accept-Ranges"} {
			h.Del(name)
		}
		// They describe the object, and SDKs would check the error body against them.
		for name := range h {
			if strings.HasPrefix(name, "X-Amz-Checksum-") {
				delete(h, name)
			}
		}
	}
	if status == http.StatusPreconditionFailed {
		reject(c.ResponseWriter, status, &authError{Code: "PreconditionFailed",
			Message: "The object does not meet If-Match or If-Unmodified-Since."})
		return
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *conditional) Write(p []byte) (int, error) {
	c.WriteHeader(http.StatusOK)
	if c.dropped {
		return len(p), nil
	}
	return c.ResponseWriter.Write(p)
}

// evaluate follows RFC 9110 section 13.2.2, as S3 does: an ETag condition makes
// the date condition next to it irrelevant.
func evaluate(asked, object http.Header, status int) int {
	etag := object.Get("ETag")
	modified, errModified := http.ParseTime(object.Get("Last-Modified"))
	// after reports whether the object changed after the date in the header.
	after := func(name string) (changed, ok bool) {
		date, err := http.ParseTime(asked.Get(name))
		return modified.After(date), err == nil && errModified == nil
	}

	if want := asked.Get("If-Match"); want != "" {
		if !matchETag(want, etag, false) {
			return http.StatusPreconditionFailed
		}
	} else if changed, ok := after("If-Unmodified-Since"); ok && changed {
		return http.StatusPreconditionFailed
	}

	if have := asked.Get("If-None-Match"); have != "" {
		if matchETag(have, etag, true) {
			return http.StatusNotModified
		}
	} else if changed, ok := after("If-Modified-Since"); ok && !changed {
		return http.StatusNotModified
	}
	return status
}

// matchETag reports whether a comma separated list names etag. Quotes are
// optional; a weak W/ tag only counts where weak is true.
func matchETag(list, etag string, weak bool) bool {
	for _, tag := range strings.Split(list, ",") {
		tag = strings.TrimSpace(tag)
		if weak {
			tag = strings.TrimPrefix(tag, "W/")
		}
		if tag == "*" || strings.Trim(tag, `"`) == strings.Trim(etag, `"`) {
			return true
		}
	}
	return false
}

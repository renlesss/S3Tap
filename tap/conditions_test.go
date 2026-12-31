package tap

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReadConditions(t *testing.T) {
	for name, data := range map[string]string{"memory": "", "disk": t.TempDir()} {
		t.Run(name, func(t *testing.T) {
			s, err := New(Options{Data: data, Buckets: []string{"demo"}})
			if err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewServer(s.S3())
			defer ts.Close()
			do := func(r *http.Request) (*http.Response, string) {
				w := httptest.NewRecorder()
				s.S3().ServeHTTP(w, r)
				body, _ := io.ReadAll(w.Result().Body)
				return w.Result(), string(body)
			}
			if res, body := do(signedPut("/demo/k", "/demo/k", "hello", nil, nil)); res.StatusCode != 200 {
				t.Fatal(body)
			}
			url := presign(strings.TrimPrefix(ts.URL, "http://"), "test", "test", "", "demo", "k", time.Now().UTC())
			// presign signs a GET, so HEAD goes through the handler with its own signature.
			get := func(headers map[string]string) (*http.Response, string) {
				r, _ := http.NewRequest("GET", url, nil)
				for k, v := range headers {
					r.Header.Set(k, v)
				}
				res, err := http.DefaultClient.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				return res, string(body)
			}
			head := func(headers map[string]string) (*http.Response, string) {
				return do(signedRequest("HEAD", "/demo/k", headers))
			}
			first, _ := get(nil)
			etag := first.Header.Get("ETag")
			past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
			future := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)

			for _, c := range []struct {
				headers map[string]string
				status  int
			}{
				{map[string]string{"If-Match": etag}, 200},
				{map[string]string{"If-Match": strings.Trim(etag, `"`)}, 200},
				{map[string]string{"If-Match": `"nope", ` + etag}, 200},
				{map[string]string{"If-Match": "*"}, 200},
				{map[string]string{"If-Match": `"nope"`}, 412},
				{map[string]string{"If-None-Match": etag}, 304},
				{map[string]string{"If-None-Match": `"nope", ` + etag}, 304},
				{map[string]string{"If-None-Match": "*"}, 304},
				{map[string]string{"If-None-Match": `"nope"`}, 200},
				{map[string]string{"If-Modified-Since": past}, 200},
				{map[string]string{"If-Modified-Since": future}, 304},
				{map[string]string{"If-Modified-Since": "not a date"}, 200},
				{map[string]string{"If-Unmodified-Since": future}, 200},
				{map[string]string{"If-Unmodified-Since": past}, 412},
				// The ETag condition wins over the date condition.
				{map[string]string{"If-Match": etag, "If-Unmodified-Since": past}, 200},
				{map[string]string{"If-None-Match": `"nope"`, "If-Modified-Since": future}, 200},
				{map[string]string{"If-None-Match": etag, "If-Modified-Since": past}, 304},
				{map[string]string{"If-Match": `"nope"`, "Range": "bytes=0-1"}, 412},
			} {
				for method, send := range map[string]func(map[string]string) (*http.Response, string){"GET": get, "HEAD": head} {
					res, body := send(c.headers)
					if res.StatusCode != c.status {
						t.Errorf("%s %v: %d, want %d", method, c.headers, res.StatusCode, c.status)
						continue
					}
					if method == "GET" && c.status == 412 && !strings.Contains(body, "PreconditionFailed") {
						t.Errorf("%v: %s", c.headers, body)
					}
					if method == "GET" && c.status != 200 && strings.Contains(body, "hello") {
						t.Errorf("%v: object sent with %d", c.headers, c.status)
					}
					if method == "GET" && c.status == 200 && body != "hello" {
						t.Errorf("%v: body %q", c.headers, body)
					}
				}
			}
		})
	}
}

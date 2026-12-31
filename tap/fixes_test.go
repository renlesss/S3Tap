package tap

import (
	"encoding/json"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type client struct {
	t *testing.T
	s *Server
}

func newClient(t *testing.T, o Options) client {
	t.Helper()
	o.Buckets = []string{"demo"}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return client{t, s}
}

// do sends a signed request; headers are part of the signature.
func (c client) do(method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	path, _, _ := strings.Cut(target, "?")
	w := httptest.NewRecorder()
	c.s.S3().ServeHTTP(w, signedSend(method, target, path, body, headers, nil))
	return w
}

func (c client) ok(method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	c.t.Helper()
	w := c.do(method, target, body, headers)
	if w.Code >= 300 {
		c.t.Fatalf("%s %s: %d %s", method, target, w.Code, w.Body)
	}
	return w
}

func stores(t *testing.T, f func(t *testing.T, data string)) {
	t.Run("memory", func(t *testing.T) { f(t, "") })
	t.Run("disk", func(t *testing.T) { f(t, t.TempDir()) })
}

// filesWith lists the files under dir whose contents include text.
func filesWith(t *testing.T, dir, text string) (found []string) {
	t.Helper()
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if data, _ := os.ReadFile(path); strings.Contains(string(data), text) {
				found = append(found, path)
			}
		}
		return nil
	})
	return found
}

func TestAuthHeadersNotStored(t *testing.T) {
	stores(t, func(t *testing.T, data string) {
		c := newClient(t, Options{Data: data})
		auth := map[string]string{"x-amz-security-token": "SESSION-TOKEN", "x-amz-meta-owner": "me"}
		c.ok("PUT", "/demo/put", "x", auth)
		c.ok("PUT", "/demo/copy", "", map[string]string{"x-amz-security-token": "SESSION-TOKEN", "x-amz-copy-source": "/demo/put"})
		started := c.ok("POST", "/demo/multi?uploads=", "", auth).Body.String()
		id := regexp.MustCompile(`<UploadId>(.+)</UploadId>`).FindStringSubmatch(started)[1]
		etag := c.ok("PUT", "/demo/multi?partNumber=1&uploadId="+id, "x", auth).Header().Get("ETag")
		c.ok("POST", "/demo/multi?uploadId="+id, "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"+etag+"</ETag></Part></CompleteMultipartUpload>", auth)

		check := func(key string) {
			t.Helper()
			for _, method := range []string{"GET", "HEAD"} {
				h := c.ok(method, "/demo/"+key, "", nil).Header()
				for name := range h {
					switch strings.ToLower(name) {
					case "x-amz-security-token", "x-amz-date", "x-amz-content-sha256":
						t.Errorf("%s %s returns %s", method, key, name)
					}
				}
				if strings.Join(h["x-amz-meta-owner"], "") != "me" { // sent lower-cased, as S3 does
					t.Errorf("%s %s lost its metadata", method, key)
				}
			}
		}
		for _, key := range []string{"put", "copy", "multi"} {
			check(key)
		}
		if data == "" {
			return
		}
		if found := filesWith(t, data, "SESSION-TOKEN"); found != nil {
			t.Errorf("token stored in %v", found)
		}

		// Metadata written by v0.5.0 still holds the token.
		old := filesWith(t, filepath.Join(data, "metadata"), `"me"`)
		for _, path := range old {
			raw, _ := os.ReadFile(path)
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			m["Meta"].(map[string]any)["X-Amz-Security-Token"] = "OLD-TOKEN"
			raw, _ = json.Marshal(m)
			os.WriteFile(path, raw, 0o600)
		}
		check("put")
		c.ok("PUT", "/demo/recopy", "", map[string]string{"x-amz-copy-source": "/demo/put"})
		check("recopy")
		if found := filesWith(t, data, "OLD-TOKEN"); len(found) != len(old) {
			t.Errorf("an old token was copied: %v", found)
		}
	})
}

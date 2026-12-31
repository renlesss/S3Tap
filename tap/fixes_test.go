package tap

import (
	"encoding/json"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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

var keyTags = regexp.MustCompile(`<Key>([^<]*)</Key>`)
var prefixTags = regexp.MustCompile(`<CommonPrefixes>\s*<Prefix>([^<]*)</Prefix>`)

func (c client) list(query string) (keys, prefixes []string) {
	c.t.Helper()
	body := c.ok("GET", "/demo?"+query, "", nil).Body.String()
	for _, m := range keyTags.FindAllStringSubmatch(body, -1) {
		keys = append(keys, m[1])
	}
	for _, m := range prefixTags.FindAllStringSubmatch(body, -1) {
		prefixes = append(prefixes, m[1])
	}
	return keys, prefixes
}

func TestStrayFiles(t *testing.T) {
	dir := t.TempDir()
	c := newClient(t, Options{Data: dir})
	for _, key := range []string{"a", "d/b", "d/.DS_Store-real", "e-f"} {
		c.ok("PUT", "/demo/"+key, "1", nil)
	}
	for _, name := range []string{".DS_Store", "d/.DS_Store", "Thumbs.db", "junk/only.txt"} {
		path := filepath.Join(dir, "buckets", "demo", filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(path), 0o700)
		if err := os.WriteFile(path, []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for query, want := range map[string][2][]string{
		"":                     {{"a", "d/.DS_Store-real", "d/b", "e-f"}, nil},
		"list-type=2":          {{"a", "d/.DS_Store-real", "d/b", "e-f"}, nil},
		"delimiter=%2F":        {{"a", "e-f"}, {"d/"}},
		"prefix=d%2F":          {{"d/.DS_Store-real", "d/b"}, nil},
		"max-keys=1&marker=a":  {{"d/.DS_Store-real"}, nil},
		"delimiter=-":          {{"a", "d/b"}, {"d/.DS_Store-", "e-"}},
		"prefix=junk%2F":       {nil, nil},
		"prefix=nothing%2Fyet": {nil, nil},
	} {
		keys, prefixes := c.list(query)
		if !slices.Equal(keys, want[0]) || !slices.Equal(prefixes, want[1]) {
			t.Errorf("%q: %q %q, want %q", query, keys, prefixes, want)
		}
	}
	for _, method := range []string{"GET", "HEAD"} {
		if w := c.do(method, "/demo/.DS_Store", "", nil); w.Code != 404 {
			t.Errorf("%s stray file: %d %s", method, w.Code, w.Body)
		}
	}
	if w := c.do("PUT", "/demo/copy", "", map[string]string{"x-amz-copy-source": "/demo/.DS_Store"}); w.Code != 404 {
		t.Errorf("copy of stray file: %d %s", w.Code, w.Body)
	}
	ui := httptest.NewRecorder()
	c.s.UI().ServeHTTP(ui, httptest.NewRequest("GET", "http://127.0.0.1:9001/api/objects?bucket=demo&prefix=", nil))
	if ui.Code != 200 {
		t.Errorf("UI list: %d %s", ui.Code, ui.Body)
	}
	c.ok("PUT", "/demo/.DS_Store", "uploaded", nil)
	if keys, _ := c.list("prefix=.DS"); !slices.Equal(keys, []string{".DS_Store"}) {
		t.Errorf("an uploaded .DS_Store is an object: %q", keys)
	}
}

func TestRefusedProtections(t *testing.T) {
	stores(t, func(t *testing.T, data string) {
		c := newClient(t, Options{Data: data})
		c.ok("PUT", "/demo/k", "original", nil)
		for name, value := range map[string]string{
			"x-amz-server-side-encryption-customer-algorithm":             "AES256",
			"x-amz-server-side-encryption-customer-key":                   "a2V5",
			"x-amz-copy-source-server-side-encryption-customer-algorithm": "AES256",
			"x-amz-object-lock-mode":                                      "COMPLIANCE",
			"x-amz-object-lock-retain-until-date":                         "2030-01-01T00:00:00Z",
			"x-amz-object-lock-legal-hold":                                "ON",
		} {
			headers := map[string]string{name: value}
			for _, r := range [][2]string{{"PUT", "/demo/k"}, {"POST", "/demo/k?uploads="}, {"GET", "/demo/k"}, {"HEAD", "/demo/k"}} {
				w := c.do(r[0], r[1], "changed", headers)
				if w.Code != 501 {
					t.Errorf("%s %s with %s: %d", r[0], r[1], name, w.Code)
				}
			}
		}
		if body := c.ok("GET", "/demo/k", "", nil).Body.String(); body != "original" {
			t.Errorf("object changed: %q", body)
		}
		if w := c.do("GET", "/demo/k?X-Amz-Server-Side-Encryption-Customer-Algorithm=AES256", "", nil); w.Code != 501 {
			t.Errorf("SSE-C in the query: %d", w.Code)
		}
		if w := c.do("PUT", "/locked", "", map[string]string{"x-amz-bucket-object-lock-enabled": "true"}); w.Code != 501 {
			t.Errorf("locked bucket: %d", w.Code)
		}
		if w := c.do("HEAD", "/locked", "", nil); w.Code != 404 {
			t.Errorf("locked bucket was created: %d", w.Code)
		}
		c.ok("PUT", "/unlocked", "", map[string]string{"x-amz-bucket-object-lock-enabled": "false"})
	})
}

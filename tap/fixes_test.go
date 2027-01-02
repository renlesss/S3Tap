package tap

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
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

func TestMaxKeysZero(t *testing.T) {
	stores(t, func(t *testing.T, data string) {
		c := newClient(t, Options{Data: data})
		for _, key := range []string{"a", "b"} {
			c.ok("PUT", "/demo/"+key, "1", nil)
		}
		for _, tc := range []struct {
			query string
			v2    bool
		}{
			{"max-keys=0", false},
			{"list-type=2&max-keys=0", true},
			{"max-keys=0&prefix=a&delimiter=%2F", false},
		} {
			body := c.ok("GET", "/demo?"+tc.query, "", nil).Body.String()
			if strings.Contains(body, "<Contents>") || strings.Contains(body, "<CommonPrefixes>") {
				t.Errorf("%q: keys returned: %s", tc.query, body)
			}
			if !strings.Contains(body, "<IsTruncated>false</IsTruncated>") || !strings.Contains(body, "<MaxKeys>0</MaxKeys>") {
				t.Errorf("%q: %s", tc.query, body)
			}
			if v2 := strings.Contains(body, "<KeyCount>0</KeyCount>"); v2 != tc.v2 {
				t.Errorf("%q: KeyCount present %v, want %v: %s", tc.query, v2, tc.v2, body)
			}
			if keys, prefixes := c.list(tc.query); len(keys) != 0 || len(prefixes) != 0 {
				t.Errorf("%q: %q %q", tc.query, keys, prefixes)
			}
		}
		// A bucket that is not there still says so.
		if w := c.do("GET", "/absent?max-keys=0", "", nil); w.Code != 404 || !strings.Contains(w.Body.String(), "NoSuchBucket") {
			t.Errorf("missing bucket: %d %s", w.Code, w.Body)
		}
		// A real limit still lists keys.
		if keys, _ := c.list("max-keys=1"); len(keys) != 1 {
			t.Errorf("max-keys=1: %q", keys)
		}
	})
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

func TestDeleteObjectsETag(t *testing.T) {
	stores(t, func(t *testing.T, data string) {
		c := newClient(t, Options{Data: data})
		put := func(key, body string) string {
			return c.ok("PUT", "/demo/"+key, body, nil).Header().Get("ETag")
		}
		exists := func(key string) bool { return c.do("HEAD", "/demo/"+key, "", nil).Code == 200 }
		object := func(key, etag string) string {
			return "<Object><Key>" + key + "</Key><ETag>" + etag + "</ETag></Object>"
		}
		remove := func(objects string) string {
			return c.ok("POST", "/demo?delete=", "<Delete>"+objects+"</Delete>", nil).Body.String()
		}

		etag := put("kept", "1")
		put("plain", "1")
		put("quoted", "1")
		put("bare", "1")
		put("star", "1")
		body := remove(object("kept", `"nope"`) + "<Object><Key>plain</Key></Object>" + object("quoted", etag) +
			object("bare", strings.Trim(etag, `"`)) + object("star", "*") + object("missing", etag))
		for key, want := range map[string]bool{"kept": true, "plain": false, "quoted": false, "bare": false, "star": false} {
			if exists(key) != want {
				t.Errorf("%s exists: %v, want %v", key, !want, want)
			}
		}
		for _, want := range []string{"<Key>kept</Key><Code>PreconditionFailed</Code>", "<Key>missing</Key><Code>NoSuchKey</Code>", "<Deleted><Key>plain</Key>"} {
			if !strings.Contains(body, want) {
				t.Errorf("want %s in %s", want, body)
			}
		}
		if body := remove("<Quiet>true</Quiet>" + object("kept", `"nope"`)); !strings.Contains(body, "PreconditionFailed") || !exists("kept") {
			t.Errorf("only failures: %s", body)
		}
		for _, field := range []string{"<Size>9</Size>", "<LastModifiedTime>Mon, 01 Jan 2001 00:00:00 GMT</LastModifiedTime>"} {
			w := c.do("POST", "/demo?delete=", "<Delete><Object><Key>kept</Key>"+field+"</Object></Delete>", nil)
			if w.Code != 501 || !exists("kept") {
				t.Errorf("%s: %d %s", field, w.Code, w.Body)
			}
		}

		// A write between the check and the delete must survive.
		for range 200 {
			old := put("race", "old")
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				c.do("POST", "/demo?delete=", "<Delete>"+object("race", old)+"</Delete>", nil)
			}()
			go func() { defer wg.Done(); c.do("PUT", "/demo/race", "new", nil) }()
			wg.Wait()
			if w := c.do("GET", "/demo/race", "", nil); w.Body.String() != "new" {
				t.Fatalf("a conditional delete removed a newer object: %d %s", w.Code, w.Body)
			}
		}
	})
}

func TestLinkWithRegion(t *testing.T) {
	c := newClient(t, Options{Region: "eu-west-1"})
	ui := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:9001"+target, strings.NewReader(body))
		r.Header.Set("X-S3tap", "1")
		w := httptest.NewRecorder()
		c.s.UI().ServeHTTP(w, r)
		return w
	}
	ui("PUT", "/api/object?bucket=demo&key=a", "hi")
	var link string
	if err := json.Unmarshal(ui("GET", "/api/presign?bucket=demo&key=a", "").Body.Bytes(), &link); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	c.s.S3().ServeHTTP(w, httptest.NewRequest(http.MethodGet, link, nil))
	if w.Code != 200 || w.Body.String() != "hi" {
		t.Errorf("link: %d %s", w.Code, w.Body)
	}
}

// The request log can be exported and shared.
func TestTokenNotInRequestLog(t *testing.T) {
	c := newClient(t, Options{})
	// A wrong signature records the canonical request, which lists signed headers.
	r := signedSend("GET", "/demo/k", "/demo/other", "", map[string]string{"x-amz-security-token": "SESSION-TOKEN"}, nil)
	c.s.S3().ServeHTTP(httptest.NewRecorder(), r)
	q := signedSend("GET", "/demo/k?X-Amz-Security-Token=QUERY-TOKEN&X-Amz-Signature=00", "/demo/k", "", nil, nil)
	q.URL.RawQuery += "&X-Amz-Credential=test%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Expires=604800&X-Amz-Date=" + q.Header.Get("X-Amz-Date")
	q.URL.RawQuery = strings.Replace(q.URL.RawQuery, "test%2F20260101", "test%2F"+q.Header.Get("X-Amz-Date")[:8], 1)
	c.s.S3().ServeHTTP(httptest.NewRecorder(), q)

	w := httptest.NewRecorder()
	c.s.UI().ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1:9001/api/requests", nil))
	log := w.Body.String()
	for _, token := range []string{"SESSION-TOKEN", "QUERY-TOKEN"} {
		if strings.Contains(log, token) {
			t.Errorf("%s is in the request log: %s", token, log)
		}
	}
	if strings.Count(log, "REDACTED") < 2 {
		t.Errorf("want both canonical requests, redacted: %s", log)
	}
}

// The terminal output gets pasted into bug reports.
func TestTokenNotInTerminalLog(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	c := newClient(t, Options{})
	// A wrong signature logs the canonical request, with the token in a header
	// line or in the query.
	r := signedSend("GET", "/demo/k", "/demo/other", "", map[string]string{"x-amz-security-token": "SESSION-TOKEN"}, nil)
	c.s.S3().ServeHTTP(httptest.NewRecorder(), r)
	q := signedSend("GET", "/demo/k", "/demo/k", "", nil, nil)
	q.Header.Del("Authorization")
	date := q.Header.Get("X-Amz-Date")
	q.URL.RawQuery = "X-Amz-Security-Token=QUERY-TOKEN&X-Amz-Signature=00&X-Amz-Expires=600&X-Amz-Date=" + date +
		"&X-Amz-Credential=test%2F" + date[:8] + "%2Fus-east-1%2Fs3%2Faws4_request"
	c.s.S3().ServeHTTP(httptest.NewRecorder(), q)

	for _, token := range []string{"SESSION-TOKEN", "QUERY-TOKEN"} {
		if strings.Contains(out.String(), token) {
			t.Errorf("%s is in the terminal log:\n%s", token, out.String())
		}
	}
	if strings.Count(out.String(), "REDACTED") != 2 {
		t.Errorf("want both canonical requests, redacted:\n%s", out.String())
	}
}

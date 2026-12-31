package tap

import (
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// signedPut signs a PUT the way a client would: signedPath goes into the
// canonical request, and every header in signed is listed in SignedHeaders.
// Headers in unsigned are added after signing.
func signedPut(target, signedPath, body string, signed, unsigned map[string]string) *http.Request {
	return signedSend("PUT", target, signedPath, body, signed, unsigned)
}

// signedSend is signedPut for any method.
func signedSend(method, target, signedPath, body string, signed, unsigned map[string]string) *http.Request {
	r := httptest.NewRequest(method, "http://127.0.0.1:9000"+target, strings.NewReader(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	date := time.Now().UTC().Format("20060102T150405Z")
	scope := date[:8] + "/us-east-1/s3/aws4_request"
	headers := map[string]string{"host": r.Host, "x-amz-date": date, "x-amz-content-sha256": "UNSIGNED-PAYLOAD"}
	for name, value := range signed {
		headers[name] = value
	}
	var names []string
	for name, value := range headers {
		names = append(names, name)
		if name != "host" {
			r.Header.Set(name, value)
		}
	}
	slices.Sort(names)
	canonical := parts{method, signedPath, canonicalQuery(r.URL.Query()), headers["x-amz-content-sha256"], names, headers}.canonical()
	signature := hex.EncodeToString(sign(signingKey("test", scope), stringToSign(date, scope, canonical)))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=test/"+scope+", SignedHeaders="+strings.Join(names, ";")+", Signature="+signature)
	for name, value := range unsigned {
		r.Header.Set(name, value)
	}
	return r
}

func strictServer(t *testing.T) func(*http.Request) (int, string) {
	t.Helper()
	s, err := New(Options{Buckets: []string{"demo"}})
	if err != nil {
		t.Fatal(err)
	}
	return func(r *http.Request) (int, string) {
		w := httptest.NewRecorder()
		s.S3().ServeHTTP(w, r)
		body, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(body)
	}
}

func TestUnsignedAmzHeader(t *testing.T) {
	do := strictServer(t)
	for _, name := range []string{"x-amz-meta-owner", "x-amz-acl", "x-amz-copy-source"} {
		code, body := do(signedPut("/demo/k", "/demo/k", "hi", nil, map[string]string{name: "demo/other"}))
		if code != 403 || !strings.Contains(body, name) {
			t.Errorf("unsigned %s: %d %s", name, code, body)
		}
		if code, body := do(signedPut("/demo/k", "/demo/k", "hi", map[string]string{"x-amz-meta-owner": "me"}, nil)); code != 200 {
			t.Errorf("signed header: %d %s", code, body)
		}
	}
}

func TestPathEncoding(t *testing.T) {
	do := strictServer(t)
	const encoded = "/demo/a%3Db%2Bc%28d%29"
	// Sent raw or encoded, the client must sign the encoded form.
	for _, target := range []string{"/demo/a=b+c(d)", encoded} {
		if code, body := do(signedPut(target, encoded, "hi", nil, nil)); code != 200 {
			t.Errorf("%s signed encoded: %d %s", target, code, body)
		}
	}
	code, body := do(signedPut("/demo/a=b+c(d)", "/demo/a=b+c(d)", "hi", nil, nil))
	if code != 403 || !strings.Contains(body, "exactly as it was sent") {
		t.Errorf("signed raw: %d %s", code, body)
	}
	// The older path hints still work.
	for signed, want := range map[string]string{"/demo/a%253Db": "twice", "/demo/a=b": "without URL-encoding", "/demo/a%3Db/": "trailing slash"} {
		if _, body := do(signedPut("/demo/a%3Db", signed, "hi", nil, nil)); !strings.Contains(body, want) {
			t.Errorf("signed %s: want %q in %s", signed, want, body)
		}
	}
	if _, body := do(signedPut("/demo/a%20b", "/demo/a b", "hi", nil, nil)); !strings.Contains(body, "without URL-encoding") {
		t.Errorf("unencoded path: %s", body)
	}
}

func TestChecksum(t *testing.T) {
	do := strictServer(t)
	const good, bad = "NhCmhg==", "AAAAAA==" // CRC32 of "hello" is good
	header := func(value string) (int, string) {
		return do(signedPut("/demo/k", "/demo/k", "hello", map[string]string{"x-amz-checksum-crc32": value}, nil))
	}
	trailer := func(lines string) (int, string) {
		body := "5\r\nhello\r\n0\r\n" + lines + "\r\n"
		return do(signedPut("/demo/k", "/demo/k", body, map[string]string{
			"x-amz-content-sha256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER", "x-amz-decoded-content-length": "5",
			"x-amz-trailer": "x-amz-checksum-crc32", "content-encoding": "aws-chunked"}, nil))
	}
	if code, body := header(good); code != 200 {
		t.Errorf("good header: %d %s", code, body)
	}
	if code, body := header(bad); code != 400 || !strings.Contains(body, "BadDigest") {
		t.Errorf("bad header: %d %s", code, body)
	}
	if code, body := trailer("x-amz-checksum-crc32:" + good + "\r\n"); code != 200 {
		t.Errorf("good trailer: %d %s", code, body)
	}
	if code, body := trailer("x-amz-checksum-crc32:" + bad + "\r\n"); code != 400 || !strings.Contains(body, "BadDigest") {
		t.Errorf("bad trailer: %d %s", code, body)
	}
	if code, body := trailer(""); code != 400 {
		t.Errorf("missing trailer: %d %s", code, body)
	}
	code, body := do(signedPut("/demo/k", "/demo/k", "hello", map[string]string{"x-amz-checksum-new": bad}, nil))
	if code != 501 {
		t.Errorf("unknown algorithm: %d %s", code, body)
	}
}

// A request that differs in a way no hint covers must not be blamed on the key.
func TestUnexplainedMismatch(t *testing.T) {
	r := signedPut("/demo/k", "/demo/other", "hi", nil, nil)
	_, body := strictServer(t)(r)
	if !strings.Contains(body, "cannot tell why") || strings.Contains(body, "likely") {
		t.Error(body)
	}
}

// signedRequest signs a request without a body; headers stay unsigned.
func signedRequest(method, path string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(method, "http://127.0.0.1:9000"+path, nil)
	date := time.Now().UTC().Format("20060102T150405Z")
	scope := date[:8] + "/us-east-1/s3/aws4_request"
	canonical := parts{method, path, "", "UNSIGNED-PAYLOAD", []string{"host", "x-amz-date"}, map[string]string{"host": r.Host, "x-amz-date": date}}.canonical()
	signature := hex.EncodeToString(sign(signingKey("test", scope), stringToSign(date, scope, canonical)))
	r.Header.Set("X-Amz-Date", date)
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=test/"+scope+", SignedHeaders=host;x-amz-date, Signature="+signature)
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	return r
}

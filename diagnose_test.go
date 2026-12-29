package main

import (
	"encoding/hex"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHints(t *testing.T) {
	date := time.Now().UTC().Format("20060102T150405Z")
	scope := date[:8] + "/us-east-1/s3/aws4_request"
	tests := []struct {
		name, url, secret, want string
		mistake                 func(*parts)
	}{
		{"newline", "/b/k", "test\n", "newline", func(*parts) {}},
		{"double encoding", "/b/a%20b", "test", "twice", func(p *parts) { p.path = "/b/a%2520b" }},
		{"raw path", "/b/a%20b", "test", "without URL-encoding", func(p *parts) { p.path = "/b/a b" }},
		{"trailing slash", "/b", "test", "trailing slash", func(p *parts) { p.path = "/b/" }},
		{"unsorted query", "/b?b=2&a=1", "test", "sort", func(p *parts) { p.query = "b=2&a=1" }},
		{"plus", "/b?prefix=a%20b", "test", "+ instead", func(p *parts) { p.query = "prefix=a+b" }},
		{"host port", "/b", "test", "without the port", func(p *parts) { p.headers["host"] = "127.0.0.1" }},
		{"wrong secret", "/b", "other", "wrong secret key", func(*parts) {}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://127.0.0.1:9000"+tt.url, nil)
			r.Header.Set("X-Amz-Date", date)
			r.Header.Set("Authorization", "AWS4-HMAC-SHA256 SignedHeaders=host;x-amz-date,")
			p := requestParts(r)
			tt.mistake(&p)
			sig := hex.EncodeToString(sign(signingKey(tt.secret, scope), stringToSign(date, scope, p.canonical())))
			r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=test/"+scope+", SignedHeaders=host;x-amz-date, Signature="+sig)
			_, fail := verify(r, "test", "test")
			if fail == nil || !strings.Contains(fail.Hint, tt.want) {
				t.Fatalf("want hint containing %q, got %+v", tt.want, fail)
			}
		})
	}
}

func TestLoopbackOnly(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:9000": true, "localhost:9000": true, "[::1]:9000": true, "": false, ":9000": false, "0.0.0.0:9000": false} {
		if isLoopback(addr) != want {
			t.Errorf("isLoopback(%q) = %v", addr, !want)
		}
	}
}

func TestChunkErrorCodes(t *testing.T) {
	for body, want := range map[string]string{"5\r\nhe": "IncompleteBody", "zz\r\n": "InvalidRequest", "1\r\nab\r\n": "InvalidRequest"} {
		_, err := decodeChunks(io.Discard, strings.NewReader(body), &signing{}, false)
		if err == nil || chunkErrorCode(err) != want {
			t.Errorf("%q: got %v, want %s", body, err, want)
		}
	}
}

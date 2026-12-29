package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCORS(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	h := cors(ok, []string{"https://app.example"})
	for _, tt := range []struct {
		method, origin string
		want           int
	}{
		{"OPTIONS", "http://localhost:5173", 204},
		{"OPTIONS", "https://app.example", 204},
		{"PUT", "http://127.0.0.1:3000", 200},
		{"GET", "", 200},
		{"GET", "https://evil.example", 403},
		{"OPTIONS", "http://localhost.evil.example", 403},
		{"GET", "null", 403},
	} {
		r := httptest.NewRequest(tt.method, "http://127.0.0.1:9000/b/k", nil)
		if tt.origin != "" {
			r.Header.Set("Origin", tt.origin)
		}
		r.Header.Set("Access-Control-Request-Method", "PUT")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Errorf("%s from %q: got %d, want %d", tt.method, tt.origin, w.Code, tt.want)
		}
	}
}

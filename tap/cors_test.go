package tap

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

func TestHostCheck(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1:9000": true, "localhost:9000": true, "[::1]:9000": true, "demo.localhost:9000": true,
		"host.docker.internal:9000": true, "app.example": true,
		"evil.example:9000": false, "127.0.0.1.evil.example": false, "": false,
	} {
		if got := allowedHost(host, []string{"https://app.example"}); got != want {
			t.Errorf("%q: got %v", host, got)
		}
	}
}

package tap

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGuard(t *testing.T) {
	reached := false
	h := guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	for url, want := range map[string]int{
		"http://127.0.0.1:9000/b/k":             200,
		"http://127.0.0.1:9000/b/k?tagging":     200,
		"http://127.0.0.1:9000/b/k?retention":   501,
		"http://127.0.0.1:9000/b/k?legal-hold=": 501,
		"http://127.0.0.1:9000/b?policy":        501,
		"http://demo.localhost:9000/k":          400,
		"http://localhost:9000/b/k?list-type=2": 200,
	} {
		reached = false
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("PUT", url, nil))
		if w.Code != want || reached != (want == 200) {
			t.Errorf("%s: got %d (reached %v), want %d", url, w.Code, reached, want)
		}
	}
}

func TestGuardStorageClass(t *testing.T) {
	reached := false
	h := guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	for _, tc := range []struct {
		method, url, class string
		want               int
	}{
		{"PUT", "http://127.0.0.1:9000/b/k", "BOGUS", 400},
		{"PUT", "http://127.0.0.1:9000/b/k", "STANDARD_IA", 200},
		{"POST", "http://127.0.0.1:9000/b/k?uploads=", "BOGUS", 400},
		{"GET", "http://127.0.0.1:9000/b/k", "BOGUS", 200},
	} {
		reached = false
		r := httptest.NewRequest(tc.method, tc.url, nil)
		r.Header.Set("X-Amz-Storage-Class", tc.class)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || reached != (tc.want == 200) {
			t.Errorf("%s %s %s: got %d (reached %v), want %d", tc.method, tc.url, tc.class, w.Code, reached, tc.want)
		}
	}
}

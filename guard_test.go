package main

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

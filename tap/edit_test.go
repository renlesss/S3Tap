package tap

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/johannesboyne/gofakes3/backend/s3afero"
)

func TestEdit(t *testing.T) {
	fs, err := s3afero.FsPath(t.TempDir(), s3afero.FsPathCreateAll)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := s3afero.MultiBucket(fs)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.CreateBucket("demo"); err != nil {
		t.Fatal(err)
	}
	api := browse(backend, "127.0.0.1:9000", "test", "test", "")
	do := func(method, url, body string, header bool) int {
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		if header {
			r.Header.Set("X-S3tap", "1")
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w.Code
	}
	for _, tt := range []struct {
		method, url string
		header      bool
		want        int
	}{
		{"PUT", "/api/object?bucket=demo&key=a.txt", false, http.StatusForbidden},
		{"PUT", "/api/object?bucket=demo&key=../x", true, http.StatusBadRequest},
		{"PUT", "/api/object?bucket=demo&key=d/a.txt", true, http.StatusOK},
		{"GET", "/api/download?bucket=demo&key=d/a.txt", false, http.StatusOK},
		{"DELETE", "/api/object?bucket=demo&key=d/a.txt", false, http.StatusForbidden},
		{"DELETE", "/api/object?bucket=demo&key=d/a.txt", true, http.StatusOK},
		{"GET", "/api/download?bucket=demo&key=d/a.txt", false, http.StatusNotFound},
	} {
		if got := do(tt.method, tt.url, "hi", tt.header); got != tt.want {
			t.Errorf("%s %s: got %d, want %d", tt.method, tt.url, got, tt.want)
		}
	}
}

func TestPresignVerifies(t *testing.T) {
	link := presign("127.0.0.1:9000", "test", "test", "", "demo", "مجلد/a b+c #?.txt", time.Now().UTC())
	if _, fail := verify(httptest.NewRequest("GET", link, nil), "test", "test"); fail != nil {
		t.Fatalf("%s: %+v", link, fail)
	}
}

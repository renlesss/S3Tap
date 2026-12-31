package tap

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/johannesboyne/gofakes3/backend/s3afero"
)

func TestBrowse(t *testing.T) {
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
	for _, key := range []string{"a.html", "dir/b c.txt"} {
		if _, err := backend.PutObject("demo", key, map[string]string{}, strings.NewReader("hi"), 2, nil); err != nil {
			t.Fatal(err)
		}
	}
	for url, want := range map[string]string{
		"/api/buckets":                                `["demo"]`,
		"/api/objects?bucket=demo":                    `{"Folders":["dir/"],"Files":[{"Key":"a.html","Size":2}]}`,
		"/api/objects?bucket=demo&prefix=dir/":        `{"Folders":[],"Files":[{"Key":"dir/b c.txt","Size":2}]}`,
		"/api/download?bucket=demo&key=dir%2Fb+c.txt": "hi",
	} {
		w := httptest.NewRecorder()
		browse(backend, "", "", "", "").ServeHTTP(w, httptest.NewRequest("GET", url, nil))
		if got := strings.TrimSpace(w.Body.String()); w.Code != http.StatusOK || got != want {
			t.Errorf("%s: %d %s, want %s", url, w.Code, got, want)
		}
	}
	w := httptest.NewRecorder()
	browse(backend, "", "", "", "").ServeHTTP(w, httptest.NewRequest("GET", "/api/download?bucket=demo&key=a.html", nil))
	if !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") || w.Header().Get("Content-Type") != "application/octet-stream" {
		t.Errorf("HTML must download, got headers %v", w.Header())
	}
}

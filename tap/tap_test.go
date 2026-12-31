package tap

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestServer(t *testing.T) {
	s, err := New(Options{Buckets: []string{"demo"}, Region: "us-east-1", FailMatch: "partNumber=2"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.S3())
	defer ts.Close()
	host := strings.TrimPrefix(ts.URL, "http://")

	get := func(url string) int {
		res, err := http.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := get(presign(host, "test", "test", "", "demo", "nothing", time.Now().UTC())); code != 404 {
		t.Errorf("signed GET of a missing key: %d", code)
	}
	if code := get(ts.URL + "/demo/k?partNumber=2"); code != 503 {
		t.Errorf("fail match: %d", code)
	}
	res, err := http.Post(ts.URL+"/demo", "multipart/form-data; boundary=x", strings.NewReader("--x--"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 501 || !strings.Contains(string(body), "presigned PUT") {
		t.Errorf("presigned POST: %d %s", res.StatusCode, body)
	}
	got := s.Requests()
	if len(got) != 3 || got[1].ErrorCode != "SlowDown" {
		t.Errorf("requests: %+v", got)
	}
}

func TestRegion(t *testing.T) {
	s, err := New(Options{Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	// presign signs for us-east-1.
	s.S3().ServeHTTP(w, httptest.NewRequest("GET", presign("127.0.0.1:9000", "test", "test", "", "demo", "k", time.Now().UTC()), nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "eu-west-1") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestBadOptions(t *testing.T) {
	for _, o := range []Options{{FailRate: 2}, {FailMatch: "("}, {Buckets: []string{".."}}} {
		if _, err := New(o); err == nil {
			t.Errorf("%+v: want error", o)
		}
	}
}

func TestCurlQuoting(t *testing.T) {
	r := httptest.NewRequest("GET", "http://127.0.0.1:9000/b/a%27b?X-Amz-Signature=secret&x=1", nil)
	r.Header.Set("Content-Type", "a'; rm -rf ~; '")
	got := curlCommand(r, "")
	if strings.Contains(got, "secret") || !strings.Contains(got, `'Content-Type: a'\''; rm -rf ~; '\'''`) {
		t.Error(got)
	}
}

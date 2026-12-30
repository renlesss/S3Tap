package tap

import (
	"strings"
	"testing"

	"github.com/johannesboyne/gofakes3"
)

func TestDiskKeys(t *testing.T) {
	d, err := storage(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	put := func(bucket, key string) error {
		_, err := d.PutObject(bucket, key, map[string]string{}, strings.NewReader("hi"), 2, nil)
		return err
	}
	for _, bucket := range []string{"aaa", "bbb"} {
		if err := d.CreateBucket(bucket); err != nil {
			t.Fatal(err)
		}
	}
	if err := put("bbb", "victim"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"../bbb/victim", "/abs", "a//b", "./a", "dir/"} {
		if put("aaa", key) == nil {
			t.Errorf("put %q: want error", key)
		}
		if _, err := d.DeleteObject("aaa", key); err == nil {
			t.Errorf("delete %q: want error", key)
		}
		if _, err := d.DeleteMulti("aaa", key); err == nil {
			t.Errorf("multi delete %q: want error", key)
		}
		if _, err := d.CopyObject("bbb", "victim", "aaa", key, map[string]string{}); err == nil {
			t.Errorf("copy to %q: want error", key)
		}
	}
	if _, err := d.HeadObject("bbb", "victim"); err != nil {
		t.Fatalf("victim is gone: %v", err)
	}

	// Keys below a file or naming a folder do not exist. Deleting them is a
	// no-op that must leave the file alone.
	for _, key := range []string{"victim/below", "victim/a/b"} {
		if _, err := d.DeleteObject("bbb", key); err != nil {
			t.Errorf("delete %q: %v", key, err)
		}
		if res, err := d.DeleteMulti("bbb", key); err != nil || res.AsError() != nil || len(res.Deleted) != 1 {
			t.Errorf("multi delete %q: %+v %v", key, res, err)
		}
		if _, err := d.HeadObject("bbb", key); !gofakes3.HasErrorCode(err, gofakes3.ErrNoSuchKey) {
			t.Errorf("head %q: %v", key, err)
		}
	}
	if _, err := d.HeadObject("bbb", "victim"); err != nil {
		t.Fatalf("victim is gone: %v", err)
	}

	// A file and a folder cannot share a name; deleting frees the folder.
	if err := put("aaa", "x/y/z"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"x", "x/y/z/w"} {
		if err := put("aaa", key); err == nil || !strings.Contains(err.Error(), "folder") {
			t.Errorf("put %q: %v", key, err)
		}
	}
	if _, err := d.DeleteObject("aaa", "x/y/z"); err != nil {
		t.Fatal(err)
	}
	if err := put("aaa", "x"); err != nil {
		t.Errorf("folder was not pruned: %v", err)
	}

	for _, key := range []string{"p/1", "p/2", "p/sub/3"} {
		if err := put("bbb", key); err != nil {
			t.Fatal(err)
		}
	}
	prefix, delimiter := "p/", "/"
	p := gofakes3.NewPrefix(&prefix, &delimiter)
	var got []string
	page := gofakes3.ListBucketPage{MaxKeys: 1}
	for range 5 {
		list, err := d.ListBucket("bbb", &p, page)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range list.Contents {
			got = append(got, c.Key)
		}
		for _, c := range list.CommonPrefixes {
			got = append(got, c.Prefix)
		}
		if !list.IsTruncated {
			break
		}
		page.Marker, page.HasMarker = list.NextMarker, true
	}
	if strings.Join(got, " ") != "p/1 p/2 p/sub/" {
		t.Errorf("pages: %v", got)
	}
}

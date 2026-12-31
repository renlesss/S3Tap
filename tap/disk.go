package tap

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3afero"
)

// disk stores objects as plain files. It refuses keys a file system would
// silently change, and adds what the storage library leaves out.
type disk struct {
	*s3afero.MultiBucketBackend
	root string     // holds one directory per bucket
	mu   sync.Mutex // keeps pruning from racing with writes
}

// checkKey rejects keys such as "../x" or "a//b" that would land on another file.
func checkKey(key string) error {
	if path.Clean("/"+key) != "/"+key {
		return gofakes3.ErrorMessage(gofakes3.ErrNotImplemented,
			`S3Tap cannot store the key "`+key+`" as a file (".", "..", "//" or a leading or trailing slash). Nothing was changed. Run with -memory to use such keys.`)
	}
	return nil
}

// checkConflict explains why "a" and "a/b" cannot both be files.
func (d *disk) checkConflict(bucket, key string) error {
	if gofakes3.ValidateBucketName(bucket) != nil {
		return nil // the library reports it
	}
	full := filepath.Join(d.root, bucket, filepath.FromSlash(key))
	info, err := os.Stat(full)
	conflict := err == nil && info.IsDir()
	for p := path.Dir(key); p != "."; p = path.Dir(p) {
		info, err := os.Stat(filepath.Join(d.root, bucket, filepath.FromSlash(p)))
		conflict = conflict || (err == nil && !info.IsDir())
	}
	if conflict {
		return gofakes3.ErrorMessage(gofakes3.ErrNotImplemented,
			`S3Tap cannot store "`+key+`" on disk: one key is used both as a file and as a folder. Run with -memory to allow it.`)
	}
	return nil
}

// noFile reports that the bucket exists but the key is not a file in it: it is
// missing, a folder, or below a file. S3 treats all three as "no such key".
func (d *disk) noFile(bucket, key string) bool {
	if gofakes3.ValidateBucketName(bucket) != nil {
		return false // the library reports it
	}
	if info, err := os.Stat(filepath.Join(d.root, bucket)); err != nil || !info.IsDir() {
		return false
	}
	info, err := os.Stat(filepath.Join(d.root, bucket, filepath.FromSlash(key)))
	return err != nil || info.IsDir()
}

func (d *disk) GetObject(bucket, key string, r *gofakes3.ObjectRangeRequest) (*gofakes3.Object, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	if d.noFile(bucket, key) {
		return nil, gofakes3.KeyNotFound(key)
	}
	obj, err := d.MultiBucketBackend.GetObject(bucket, key, r)
	if stray(err) {
		return nil, gofakes3.KeyNotFound(key)
	}
	if obj != nil {
		forget(obj.Metadata)
	}
	return obj, err
}

func (d *disk) HeadObject(bucket, key string) (*gofakes3.Object, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	if d.noFile(bucket, key) {
		return nil, gofakes3.KeyNotFound(key)
	}
	obj, err := d.MultiBucketBackend.HeadObject(bucket, key)
	if stray(err) {
		return nil, gofakes3.KeyNotFound(key)
	}
	if obj != nil {
		forget(obj.Metadata)
	}
	return obj, err
}

func (d *disk) PutObject(bucket, key string, meta map[string]string, input io.Reader, size int64, c *gofakes3.PutConditions) (gofakes3.PutObjectResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := checkKey(key); err != nil {
		return gofakes3.PutObjectResult{}, err
	}
	if err := d.checkConflict(bucket, key); err != nil {
		return gofakes3.PutObjectResult{}, err
	}
	return d.MultiBucketBackend.PutObject(bucket, key, meta, input, size, c)
}

func (d *disk) CopyObject(srcBucket, srcKey, dstBucket, dstKey string, meta map[string]string) (gofakes3.CopyObjectResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	err := checkKey(srcKey)
	if err == nil {
		err = checkKey(dstKey)
	}
	if err == nil {
		err = d.checkConflict(dstBucket, dstKey) // needs a checked key
	}
	if err != nil {
		return gofakes3.CopyObjectResult{}, err
	}
	result, err := d.MultiBucketBackend.CopyObject(srcBucket, srcKey, dstBucket, dstKey, meta)
	if stray(err) {
		err = gofakes3.KeyNotFound(srcKey)
	}
	return result, err
}

func (d *disk) DeleteObject(bucket, key string) (gofakes3.ObjectDeleteResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := checkKey(key); err != nil {
		return gofakes3.ObjectDeleteResult{}, err
	}
	return d.delete(bucket, key)
}

func (d *disk) DeleteMulti(bucket string, keys ...string) (gofakes3.MultiDeleteResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out gofakes3.MultiDeleteResult
	for _, key := range keys {
		if err := checkKey(key); err != nil {
			return out, err // nothing is deleted
		}
	}
	for _, key := range keys {
		if _, err := d.delete(bucket, key); err != nil {
			return out, err
		}
		out.Deleted = append(out.Deleted, gofakes3.ObjectID{Key: key})
	}
	return out, nil
}

// delete removes one checked key. Deleting a key that is not there succeeds.
func (d *disk) delete(bucket, key string) (gofakes3.ObjectDeleteResult, error) {
	if d.noFile(bucket, key) {
		return gofakes3.ObjectDeleteResult{}, nil
	}
	result, err := d.MultiBucketBackend.DeleteObject(bucket, key)
	if err == nil {
		d.prune(bucket, key)
	}
	return result, err
}

// prune removes folders a delete left empty, as S3 has no folders.
func (d *disk) prune(bucket, key string) {
	for p := path.Dir(key); p != "."; p = path.Dir(p) {
		dir := filepath.Join(d.root, bucket, filepath.FromSlash(p))
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || os.Remove(dir) != nil {
			return // not an empty folder
		}
	}
}

// stray reports a file S3Tap did not store, such as .DS_Store: the library
// finds no metadata for it and fails with "file does not exist".
func stray(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// objects lists the stored objects that match prefix. The library cannot do
// this: one stray file in the bucket makes its whole listing fail.
func (d *disk) objects(bucket string, prefix *gofakes3.Prefix) (*gofakes3.ObjectList, error) {
	if gofakes3.ValidateBucketName(bucket) != nil {
		return nil, gofakes3.BucketNotFound(bucket)
	}
	if prefix == nil {
		prefix = &gofakes3.Prefix{}
	}
	root := filepath.Join(d.root, bucket)
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return nil, gofakes3.BucketNotFound(bucket)
	}
	out, folders := gofakes3.NewObjectList(), map[string]bool{}
	err := filepath.WalkDir(root, func(file string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // deleted while listing
		}
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		var match gofakes3.PrefixMatch
		if !prefix.Match(key, &match) || match.CommonPrefix && folders[match.MatchedPart] {
			return nil
		}
		obj, err := d.MultiBucketBackend.HeadObject(bucket, key)
		if stray(err) || gofakes3.HasErrorCode(err, gofakes3.ErrNoSuchKey) {
			return nil
		}
		if err != nil {
			return err
		}
		if match.CommonPrefix {
			folders[match.MatchedPart] = true
			out.AddPrefix(match.MatchedPart)
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil // deleted while listing
		}
		out.Add(&gofakes3.Content{Key: key, Size: obj.Size, ETag: gofakes3.FormatETag(obj.Hash), LastModified: gofakes3.NewContentTime(info.ModTime())})
		return nil
	})
	if err != nil {
		return nil, err
	}
	// WalkDir visits "a/b" before "a-c"; S3 orders keys by their bytes.
	slices.SortFunc(out.Contents, func(a, b *gofakes3.Content) int { return strings.Compare(a.Key, b.Key) })
	slices.SortFunc(out.CommonPrefixes, func(a, b gofakes3.CommonPrefix) int { return strings.Compare(a.Prefix, b.Prefix) })
	return out, nil
}

// ListBucket also adds the pagination the storage library does not implement.
func (d *disk) ListBucket(bucket string, prefix *gofakes3.Prefix, page gofakes3.ListBucketPage) (*gofakes3.ObjectList, error) {
	all, err := d.objects(bucket, prefix)
	if err != nil || page.IsEmpty() {
		return all, err
	}
	type item struct {
		name    string
		content *gofakes3.Content // nil for a folder
	}
	var items []item
	for _, c := range all.Contents {
		items = append(items, item{c.Key, c})
	}
	for _, p := range all.CommonPrefixes {
		items = append(items, item{name: p.Prefix})
	}
	slices.SortFunc(items, func(a, b item) int { return strings.Compare(a.name, b.name) })

	out := gofakes3.NewObjectList()
	var count int64
	for _, it := range items {
		if page.Marker != "" && it.name <= page.Marker {
			continue
		}
		if page.MaxKeys > 0 && count == page.MaxKeys {
			out.IsTruncated = true
			break
		}
		if it.content != nil {
			out.Add(it.content)
		} else {
			out.AddPrefix(it.name)
		}
		out.NextMarker = it.name
		count++
	}
	if !out.IsTruncated {
		out.NextMarker = ""
	}
	return out, nil
}

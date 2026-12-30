package tap

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// canonicalRequest rebuilds the string the client signed.
func canonicalRequest(r *http.Request) string {
	return requestParts(r).canonical()
}

// parts is everything that goes into a canonical request.
type parts struct {
	method, path, query, payload string
	names                        []string
	headers                      map[string]string
}

func requestParts(r *http.Request) parts {
	p := parts{r.Method, encodePath(r.URL.Path), canonicalQuery(signedQuery(r)), payloadHash(r), signedHeaders(r), map[string]string{}}
	for _, name := range p.names {
		p.headers[name] = headerValue(r, name)
	}
	return p
}

func (p parts) canonical() string {
	result := p.method + "\n" + p.path + "\n" + p.query + "\n"
	for _, name := range p.names {
		result += name + ":" + p.headers[name] + "\n"
	}
	return result + "\n" + strings.Join(p.names, ";") + "\n" + p.payload
}

// signedHeaders reads the SignedHeaders=a;b;c part of the Authorization header.
func signedHeaders(r *http.Request) []string {
	if q := r.URL.Query(); q.Has("X-Amz-Signature") {
		return strings.Split(q.Get("X-Amz-SignedHeaders"), ";")
	}
	_, rest, found := strings.Cut(r.Header.Get("Authorization"), "SignedHeaders=")
	if !found {
		return nil
	}
	list, _, _ := strings.Cut(rest, ",")
	return strings.Split(list, ";")
}

// headerValue returns a header the way the client signed it.
func headerValue(r *http.Request, name string) string {
	switch name {
	case "host":
		return r.Host
	case "content-length":
		return strconv.FormatInt(r.ContentLength, 10)
	}
	joined := strings.Join(r.Header.Values(name), ",")
	return strings.Join(strings.Fields(joined), " ")
}

// encodePath encodes a decoded path the AWS way: everything except letters,
// digits, - . _ ~ and the slashes between segments. The path as sent is not
// trusted, because clients may leave characters such as = + ( ) unencoded.
func encodePath(path string) string {
	segments := strings.Split(path, "/")
	for i, s := range segments {
		segments[i] = encode(s)
	}
	return strings.Join(segments, "/")
}

// canonicalQuery sorts parameters by name and encodes them the AWS way.
func canonicalQuery(query url.Values) string {
	var parts []string
	for _, key := range slices.Sorted(maps.Keys(query)) {
		values := query[key]
		slices.Sort(values)
		for _, value := range values {
			parts = append(parts, encode(key)+"="+encode(value))
		}
	}
	return strings.Join(parts, "&")
}

// encode is url.QueryEscape, but with %20 for spaces instead of +.
func encode(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// signedQuery is the query without the signature itself (presigned URLs).
func signedQuery(r *http.Request) url.Values {
	q := r.URL.Query()
	q.Del("X-Amz-Signature")
	return q
}

func payloadHash(r *http.Request) string {
	if h := r.Header.Get("X-Amz-Content-Sha256"); h != "" {
		return h
	}
	return "UNSIGNED-PAYLOAD"
}

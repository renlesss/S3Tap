package main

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
	result := r.Method + "\n"
	result += r.URL.EscapedPath() + "\n"
	result += canonicalQuery(signedQuery(r)) + "\n"

	names := signedHeaders(r)
	for _, name := range names {
		result += name + ":" + headerValue(r, name) + "\n"
	}
	result += "\n"
	result += strings.Join(names, ";") + "\n"
	result += payloadHash(r)
	return result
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

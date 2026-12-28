package main

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// canonicalRequest rebuilds the string the client signed.
func canonicalRequest(r *http.Request) string {
	result := r.Method + "\n"
	result += r.URL.EscapedPath() + "\n"
	result += canonicalQuery(r.URL.Query()) + "\n"
	return result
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

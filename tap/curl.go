package tap

import (
	"net/http"
	"strings"
)

// curlCommand rebuilds a request as a curl command that signs itself. It holds
// no credentials, signature or body.
func curlCommand(r *http.Request, region string) string {
	if region == "" {
		region = "us-east-1"
	}
	q := r.URL.Query()
	for name := range q {
		if strings.HasPrefix(name, "X-Amz-") {
			q.Del(name)
		}
	}
	target := "http://" + r.Host + encodePath(r.URL.Path)
	if len(q) > 0 {
		target += "?" + canonicalQuery(q)
	}
	cmd := "curl --aws-sigv4 " + quote("aws:amz:"+region+":s3") + ` -u "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY"`
	if r.Method == http.MethodHead {
		cmd += " -I"
	} else {
		cmd += " -X " + quote(r.Method)
	}
	for _, name := range []string{"Content-Type", "X-Amz-Copy-Source"} {
		if v := r.Header.Get(name); v != "" {
			cmd += " -H " + quote(name+": "+v)
		}
	}
	if (r.Method == http.MethodPut || r.Method == http.MethodPost) && r.ContentLength > 0 {
		cmd += " --data-binary @BODY_FILE"
	}
	return cmd + " " + quote(target)
}

// quote makes s one shell word. Everything here comes from the client.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

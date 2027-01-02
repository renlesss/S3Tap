package tap

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"hash/crc32"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const refEmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func refSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func refHMAC(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func refSigningKey(secret, scope string) []byte {
	key := []byte("AWS4" + secret)
	for _, part := range strings.Split(scope, "/") {
		key = refHMAC(key, part)
	}
	return key
}

func refCanonicalHeaders(h map[string]string) (string, string) {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	slices.Sort(names)
	var lines strings.Builder
	for _, k := range names {
		lines.WriteString(k + ":" + strings.Join(strings.Fields(h[k]), " ") + "\n")
	}
	return lines.String(), strings.Join(names, ";")
}

func refCanonicalQuery(q url.Values) string {
	var parts []string
	for _, key := range slices.Sorted(maps.Keys(q)) {
		vals := slices.Clone(q[key])
		slices.Sort(vals)
		for _, v := range vals {
			parts = append(parts, refEncode(key)+"="+refEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func refEncode(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// refTrailerSig computes x-amz-trailer-signature from the SigV4 streaming-trailer spec.
func refTrailerSig(key []byte, date, scope, lastChunkSig string, trailers [][2]string) string {
	canon := map[string]string{}
	for _, kv := range trailers {
		canon[strings.ToLower(strings.TrimSpace(kv[0]))] = kv[1]
	}
	names := make([]string, 0, len(canon))
	for k := range canon {
		if k != "x-amz-trailer-signature" {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	var b strings.Builder
	for _, k := range names {
		b.WriteString(k + ":" + strings.Join(strings.Fields(canon[k]), " ") + "\n")
	}
	sts := "AWS4-HMAC-SHA256-TRAILER\n" + date + "\n" + scope + "\n" + lastChunkSig + "\n" + refSHA256Hex([]byte(b.String()))
	return hex.EncodeToString(refHMAC(key, sts))
}

func crc32Base64(b []byte) string {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], crc32.ChecksumIEEE(b))
	return base64.StdEncoding.EncodeToString(raw[:])
}

func sha256Base64(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestRefTrailerSignerMatchesAWSExample(t *testing.T) {
	key := refSigningKey("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20130524/us-east-1/s3/aws4_request")
	date, scope := "20130524T000000Z", "20130524/us-east-1/s3/aws4_request"
	prev := "106e2a8a18243abcf37539882f36619c00e2dfc72633413f02d3b74544bfeb8e"
	wantSigs := []string{
		"b474d8862b1487a5145d686f57f013e54db672cee1c953b3010fb58501ef5aa2",
		"1c1344b170168f8e65b41376b44b20fe354e373826ccbbe2c1d40a8cae51e5c7",
		"2ca2aba2005185cf7159c6277faf83795951dd77a3a99e6e65d5c9f85863f992",
	}
	sizes := []int{65536, 1024, 0}
	for i, n := range sizes {
		data := bytes.Repeat([]byte("a"), n)
		sts := "AWS4-HMAC-SHA256-PAYLOAD\n" + date + "\n" + scope + "\n" + prev + "\n" + refEmptySHA256 + "\n" + refSHA256Hex(data)
		prev = hex.EncodeToString(refHMAC(key, sts))
		if prev != wantSigs[i] {
			t.Fatalf("AWS chunk %d signature: got %s, want %s", i+1, prev, wantSigs[i])
		}
	}
	got := refTrailerSig(key, date, scope, prev, [][2]string{{"x-amz-checksum-crc32c", "sOO8/Q=="}})
	want := "d81f82fc3505edab99d459891051a732e8730629a2e4a59689829ca17fe2e435"
	if got != want {
		t.Fatalf("AWS trailer signature: got %s, want %s", got, want)
	}
}

type streamCase struct {
	payloadHash    string
	contentLen     int
	chunkPayloads  [][]byte
	trailerHeader  string
	wireTrailers   [][2]string // sent on the wire, before x-amz-trailer-signature
	signTrailers   [][2]string // signed set; nil means wireTrailers
	omitTrailerSig bool
	overrideSig    string
}

func streamingReq(target string, sc streamCase) *http.Request {
	date := time.Now().UTC().Format("20060102T150405Z")
	scope := date[:8] + "/us-east-1/s3/aws4_request"
	key := refSigningKey("test", scope)
	headers := map[string]string{
		"host":                 "127.0.0.1:9000",
		"x-amz-date":           date,
		"x-amz-content-sha256": sc.payloadHash,
		"content-encoding":     "aws-chunked",
	}
	if sc.contentLen >= 0 {
		headers["x-amz-decoded-content-length"] = strconv.Itoa(sc.contentLen)
	}
	if sc.trailerHeader != "" {
		headers["x-amz-trailer"] = sc.trailerHeader
	}
	canonHeaders, signedHeaders := refCanonicalHeaders(headers)
	cr := "PUT\n" + target + "\n\n" + canonHeaders + "\n" + signedHeaders + "\n" + sc.payloadHash
	sts := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + refSHA256Hex([]byte(cr))
	seedSig := hex.EncodeToString(refHMAC(key, sts))

	var body bytes.Buffer
	prev := seedSig
	for _, chunk := range sc.chunkPayloads {
		chunkSTS := "AWS4-HMAC-SHA256-PAYLOAD\n" + date + "\n" + scope + "\n" + prev + "\n" + refEmptySHA256 + "\n" + refSHA256Hex(chunk)
		sig := hex.EncodeToString(refHMAC(key, chunkSTS))
		body.WriteString(strconv.FormatInt(int64(len(chunk)), 16) + ";chunk-signature=" + sig + "\r\n")
		body.Write(chunk)
		body.WriteString("\r\n")
		prev = sig
	}
	if sc.trailerHeader != "" {
		for _, kv := range sc.wireTrailers {
			body.WriteString(kv[0] + ":" + kv[1] + "\r\n")
		}
		if strings.HasSuffix(sc.payloadHash, "-PAYLOAD-TRAILER") {
			signSet := sc.wireTrailers
			if sc.signTrailers != nil {
				signSet = sc.signTrailers
			}
			tsig := refTrailerSig(key, date, scope, prev, signSet)
			if sc.overrideSig != "" {
				tsig = sc.overrideSig
			}
			if !sc.omitTrailerSig {
				body.WriteString("x-amz-trailer-signature:" + tsig + "\r\n")
			}
		}
		body.WriteString("\r\n")
	}

	r := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:9000"+target, bytes.NewReader(body.Bytes()))
	for k, v := range headers {
		if k != "host" {
			r.Header.Set(k, v)
		}
	}
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=test/"+scope+", SignedHeaders="+signedHeaders+", Signature="+seedSig)
	return r
}

func runS3(t *testing.T, s *Server, r *http.Request) (int, string, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.S3().ServeHTTP(w, r)
	raw, _ := io.ReadAll(w.Result().Body)
	code := ""
	if strings.Contains(string(raw), "<Code>") {
		var e struct {
			Code string `xml:"Code"`
		}
		_ = xml.Unmarshal(raw, &e)
		code = e.Code
	}
	return w.Code, code, string(raw)
}

func objectStored(t *testing.T, s *Server, path string) (bool, string) {
	t.Helper()
	date := time.Now().UTC().Format("20060102T150405Z")
	scope := date[:8] + "/us-east-1/s3/aws4_request"
	h := map[string]string{"host": "127.0.0.1:9000", "x-amz-date": date}
	canonH, signedH := refCanonicalHeaders(h)
	cr := "GET\n" + path + "\n\n" + canonH + "\n" + signedH + "\nUNSIGNED-PAYLOAD"
	sig := hex.EncodeToString(refHMAC(refSigningKey("test", scope), "AWS4-HMAC-SHA256\n"+date+"\n"+scope+"\n"+refSHA256Hex([]byte(cr))))
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000"+path, nil)
	r.Header.Set("X-Amz-Date", date)
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=test/"+scope+", SignedHeaders="+signedH+", Signature="+sig)
	w := httptest.NewRecorder()
	s.S3().ServeHTTP(w, r)
	return w.Code == 200, w.Body.String()
}

func TestTrailerSignatureVerification(t *testing.T) {
	s, err := New(Options{Buckets: []string{"demo"}})
	if err != nil {
		t.Fatal(err)
	}
	hello := []byte("hello")
	crcHello := crc32Base64(hello)

	cases := []struct {
		name        string
		key         string
		sc          streamCase
		wantStatus  int
		wantErrCode string
		wantStored  bool
	}{
		{
			name: "valid signed trailer accepted",
			key:  "ok",
			sc: streamCase{
				payloadHash: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", contentLen: 5,
				chunkPayloads: [][]byte{hello, {}}, trailerHeader: "x-amz-checksum-crc32",
				wireTrailers: [][2]string{{"x-amz-checksum-crc32", crcHello}},
			},
			wantStatus: 200, wantStored: true,
		},
		{
			name: "wrong trailer signature rejected",
			key:  "bad-sig",
			sc: streamCase{
				payloadHash: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", contentLen: 5,
				chunkPayloads: [][]byte{hello, {}}, trailerHeader: "x-amz-checksum-crc32",
				wireTrailers: [][2]string{{"x-amz-checksum-crc32", crcHello}}, overrideSig: strings.Repeat("0", 64),
			},
			wantStatus: 403, wantErrCode: "SignatureDoesNotMatch", wantStored: false,
		},
		{
			name: "missing trailer signature rejected",
			key:  "missing-sig",
			sc: streamCase{
				payloadHash: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", contentLen: 5,
				chunkPayloads: [][]byte{hello, {}}, trailerHeader: "x-amz-checksum-crc32",
				wireTrailers: [][2]string{{"x-amz-checksum-crc32", crcHello}}, omitTrailerSig: true,
			},
			wantStatus: 403, wantErrCode: "SignatureDoesNotMatch", wantStored: false,
		},
		{
			name: "trailer value altered after signing rejected",
			key:  "altered-trailer",
			sc: streamCase{
				payloadHash: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", contentLen: 5,
				chunkPayloads: [][]byte{hello, {}}, trailerHeader: "x-amz-checksum-crc32",
				wireTrailers: [][2]string{{"x-amz-checksum-crc32", "AAAAAA=="}},
				signTrailers: [][2]string{{"x-amz-checksum-crc32", crcHello}},
			},
			wantStatus: 403, wantErrCode: "SignatureDoesNotMatch", wantStored: false,
		},
		{
			// Multiple trailers in mixed case and non-alphabetical wire/header order,
			// with whitespace around values.
			name: "multiple mixed-case trailers in shuffled order accepted",
			key:  "multi-trailer-ok",
			sc: streamCase{
				payloadHash: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", contentLen: 5,
				chunkPayloads: [][]byte{hello, {}},
				trailerHeader: "X-Amz-Checksum-SHA256, x-amz-checksum-crc32",
				wireTrailers: [][2]string{
					{"X-Amz-Checksum-CRC32", "  " + crcHello + " "},
					{"x-amz-checksum-sha256", sha256Base64(hello)},
				},
			},
			wantStatus: 200, wantStored: true,
		},
		{
			name: "multi-trailer stream with forged trailer signature rejected",
			key:  "multi-trailer-bad",
			sc: streamCase{
				payloadHash: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", contentLen: 5,
				chunkPayloads: [][]byte{hello, {}},
				trailerHeader: "x-amz-checksum-crc32, x-amz-checksum-sha256",
				wireTrailers: [][2]string{
					{"x-amz-checksum-sha256", sha256Base64(hello)},
					{"x-amz-checksum-crc32", crcHello},
				},
				overrideSig: strings.Repeat("a", 64),
			},
			wantStatus: 403, wantErrCode: "SignatureDoesNotMatch", wantStored: false,
		},
		{
			name: "unsigned trailer mode without trailer signature still accepted",
			key:  "unsigned-trailer",
			sc: streamCase{
				payloadHash: "STREAMING-UNSIGNED-PAYLOAD-TRAILER", contentLen: 5,
				chunkPayloads: [][]byte{hello, {}}, trailerHeader: "x-amz-checksum-crc32",
				wireTrailers: [][2]string{{"x-amz-checksum-crc32", crcHello}}, omitTrailerSig: true,
			},
			wantStatus: 200, wantStored: true,
		},
		{
			name: "signed chunks without trailers still accepted",
			key:  "no-trailer-mode",
			sc: streamCase{
				payloadHash: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", contentLen: 5,
				chunkPayloads: [][]byte{hello, {}},
			},
			wantStatus: 200, wantStored: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, errCode, body := runS3(t, s, streamingReq("/demo/"+tc.key, tc.sc))
			stored, content := objectStored(t, s, "/demo/"+tc.key)
			t.Logf("%s: status=%d error=%s object_stored=%t", tc.name, code, errCode, stored)
			if code != tc.wantStatus || (tc.wantErrCode != "" && errCode != tc.wantErrCode) || stored != tc.wantStored {
				t.Errorf("got status=%d code=%s stored=%t, want status=%d code=%s stored=%t (body=%s)", code, errCode, stored, tc.wantStatus, tc.wantErrCode, tc.wantStored, body)
			}
			if tc.wantStored && content != "hello" {
				t.Errorf("stored content %q, want %q", content, "hello")
			}
		})
	}
}

func presignedPut(target string, extra url.Values) string {
	date := time.Now().UTC().Format("20060102T150405Z")
	scope := date[:8] + "/us-east-1/s3/aws4_request"
	q := url.Values{
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {"test/" + scope},
		"X-Amz-Date":          {date},
		"X-Amz-Expires":       {"300"},
		"X-Amz-SignedHeaders": {"host"},
	}
	for k, vals := range extra {
		q[k] = vals
	}
	cq := refCanonicalQuery(q)
	cr := "PUT\n" + target + "\n" + cq + "\nhost:127.0.0.1:9000\n\nhost\nUNSIGNED-PAYLOAD"
	sts := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + refSHA256Hex([]byte(cr))
	sig := hex.EncodeToString(refHMAC(refSigningKey("test", scope), sts))
	return "http://127.0.0.1:9000" + target + "?" + cq + "&X-Amz-Signature=" + sig
}

func presignedPutReq(rawURL, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPut, rawURL, strings.NewReader(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return r
}

// AWS ignores checksum value query parameters on presigned URLs (stock JS SDK v3
// signs x-amz-checksum-crc32=AAAAAA== of the empty body), but signs them so editing
// one breaks SignatureDoesNotMatch. See LocalStack test_presigned_url_v4_x_amz_in_qs.
func TestPresignedQueryChecksumAWSBehaviour(t *testing.T) {
	s, err := New(Options{Buckets: []string{"demo"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		key   string
		extra url.Values
	}{
		{
			"crc32 empty-body placeholder from JS SDK", "query-crc32",
			url.Values{
				"x-amz-checksum-crc32":         {"AAAAAA=="},
				"x-amz-sdk-checksum-algorithm": {"CRC32"},
			},
		},
		{
			"explicit sha256 query value", "query-sha256",
			url.Values{"x-amz-checksum-sha256": {sha256Base64([]byte("different body"))}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := presignedPut("/demo/"+tc.key, tc.extra)
			code, errCode, raw := runS3(t, s, presignedPutReq(link, "123456"))
			stored, content := objectStored(t, s, "/demo/"+tc.key)
			t.Logf("%s: status=%d error=%s stored=%t content=%q", tc.name, code, errCode, stored, content)
			if code != 200 || !stored || content != "123456" {
				t.Errorf("got status=%d code=%s stored=%t content=%q (body=%s)", code, errCode, stored, content, raw)
			}
		})
	}

	t.Run("rewriting query checksum without resigning fails signature", func(t *testing.T) {
		link := presignedPut("/demo/query-tampered", url.Values{"x-amz-checksum-crc32": {"AAAAAA=="}})
		req := presignedPutReq(link, "123456")
		if !strings.Contains(req.URL.RawQuery, "AAAAAA%3D%3D") {
			t.Fatalf("expected encoded checksum in query: %s", req.URL.RawQuery)
		}
		req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "AAAAAA%3D%3D", "BBBBBB%3D%3D", 1)
		code, errCode, raw := runS3(t, s, req)
		stored, _ := objectStored(t, s, "/demo/query-tampered")
		t.Logf("tampered query value: status=%d error=%s stored=%t", code, errCode, stored)
		if code != 403 || errCode != "SignatureDoesNotMatch" || stored {
			t.Errorf("got status=%d code=%s stored=%t, want 403 SignatureDoesNotMatch (body=%s)", code, errCode, stored, raw)
		}
	})
}

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// checkBody verifies the payload against what was signed, spooling it to a
// temporary file so storage only ever sees verified, decoded bytes.
func checkBody(r *http.Request, s *signing) (func(), *authError) {
	declared := payloadHash(r)
	if declared == "UNSIGNED-PAYLOAD" {
		return func() {}, nil
	}
	f, err := os.CreateTemp("", "s3tap-*")
	if err != nil {
		return func() {}, &authError{Code: "InternalError", Message: err.Error()}
	}
	cleanup := func() { f.Close(); os.Remove(f.Name()) }
	bad := func(code, msg string) (func(), *authError) {
		return cleanup, &authError{Code: code, Message: msg}
	}
	hash := sha256.New()
	out := io.MultiWriter(f, hash)
	var n int64
	chunked := strings.HasPrefix(declared, "STREAMING-")
	if chunked {
		n, err = decodeChunks(out, r.Body, s, strings.HasPrefix(declared, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"))
		if err != nil {
			return bad("SignatureDoesNotMatch", "Chunked upload: "+err.Error())
		}
		if strconv.FormatInt(n, 10) != r.Header.Get("X-Amz-Decoded-Content-Length") {
			return bad("IncompleteBody", "Decoded size differs from X-Amz-Decoded-Content-Length.")
		}
		r.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		r.Header.Del("Content-Encoding")
	} else {
		if n, err = io.Copy(out, r.Body); err != nil {
			return bad("IncompleteBody", err.Error())
		}
		if got := hex.EncodeToString(hash.Sum(nil)); got != declared {
			return bad("XAmzContentSHA256Mismatch", "Body hashes to "+got+" but the request signed "+declared+".")
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return bad("InternalError", err.Error())
	}
	r.Body, r.ContentLength = f, n
	r.Header.Set("Content-Length", strconv.FormatInt(n, 10))
	return cleanup, nil
}

// decodeChunks strips aws-chunked framing and, if signed, checks every chunk.
func decodeChunks(out io.Writer, body io.Reader, s *signing, signed bool) (total int64, err error) {
	in := bufio.NewReader(body)
	previous := s.signature
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return total, errors.New("truncated chunk header")
		}
		sizeText, signature, _ := strings.Cut(strings.TrimSpace(line), ";chunk-signature=")
		size, err := strconv.ParseInt(sizeText, 16, 64)
		if err != nil || size < 0 || size > 64<<20 {
			return total, errors.New("bad chunk size")
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(in, data); err != nil {
			return total, errors.New("truncated chunk")
		}
		if signed {
			sum := sha256.Sum256(data)
			want := hex.EncodeToString(sign(s.key, "AWS4-HMAC-SHA256-PAYLOAD\n"+s.date+"\n"+s.scope+"\n"+previous+"\n"+emptyHash+"\n"+hex.EncodeToString(sum[:])))
			if signature != want {
				return total, errors.New("chunk signature differs")
			}
			previous = want
		}
		if size == 0 {
			// Trailing checksum headers are consumed, not verified.
			_, err = io.Copy(io.Discard, in)
			return total, err
		}
		if _, err := out.Write(data); err != nil {
			return total, err
		}
		total += size
		if end, err := in.ReadString('\n'); err != nil || end != "\r\n" {
			return total, errors.New("missing chunk terminator")
		}
	}
}

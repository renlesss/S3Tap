package tap

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
)

var (
	errChunkSignature   = errors.New("chunk signature differs")
	errTrailerSignature = errors.New("trailer signature x-amz-trailer-signature is missing or differs")
	errChunkFormat      = errors.New("malformed chunk framing")
	errStore            = errors.New("cannot store chunk")
)

func chunkErrorCode(err error) string {
	switch {
	case errors.Is(err, errChunkSignature), errors.Is(err, errTrailerSignature):
		return "SignatureDoesNotMatch"
	case errors.Is(err, errChunkFormat):
		return "InvalidRequest"
	case errors.Is(err, errStore):
		return "InternalError"
	}
	return "IncompleteBody"
}

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// checkBody verifies the payload against what was signed, spooling it to a
// temporary file so storage only ever sees verified, decoded bytes.
func checkBody(r *http.Request, s *signing) (func(), *authError) {
	declared := payloadHash(r)
	sums, fail := bodyChecksums(r)
	if fail != nil {
		return func() {}, fail
	}
	if declared == "UNSIGNED-PAYLOAD" && len(sums) == 0 {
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
	writers := []io.Writer{f, hash}
	for _, c := range sums {
		writers = append(writers, c.hash)
	}
	out := io.MultiWriter(writers...)
	var n int64
	chunked := strings.HasPrefix(declared, "STREAMING-")
	if chunked {
		var trailers map[string]string
		n, trailers, err = decodeChunks(out, r.Body, s, strings.HasPrefix(declared, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"), declared == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER")
		if err != nil {
			return bad(chunkErrorCode(err), "Chunked upload: "+err.Error())
		}
		if strconv.FormatInt(n, 10) != r.Header.Get("X-Amz-Decoded-Content-Length") {
			return bad("IncompleteBody", "Decoded size differs from X-Amz-Decoded-Content-Length.")
		}
		for _, c := range sums {
			if c.trailer {
				c.want = trailers[c.name]
			}
		}
		r.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		r.Header.Del("Content-Encoding")
	} else {
		if n, err = io.Copy(out, r.Body); err != nil {
			return bad("IncompleteBody", err.Error())
		}
		if got := hex.EncodeToString(hash.Sum(nil)); declared != "UNSIGNED-PAYLOAD" && got != declared {
			return bad("XAmzContentSHA256Mismatch", "Body hashes to "+got+" but the request signed "+declared+".")
		}
	}
	for _, c := range sums {
		if fail := c.verify(); fail != nil {
			return cleanup, fail
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return bad("InternalError", err.Error())
	}
	r.Body, r.ContentLength = f, n
	r.Header.Set("Content-Length", strconv.FormatInt(n, 10))
	return cleanup, nil
}

// decodeChunks strips aws-chunked framing and, if signed, checks every chunk and,
// when trailerSigned, the signature over the trailing headers.
// It returns the trailing headers with lower-cased names.
func decodeChunks(out io.Writer, body io.Reader, s *signing, signed, trailerSigned bool) (total int64, trailers map[string]string, err error) {
	in := bufio.NewReader(body)
	previous := s.signature
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return total, nil, errors.New("truncated chunk header")
		}
		sizeText, signature, _ := strings.Cut(strings.TrimSpace(line), ";chunk-signature=")
		size, err := strconv.ParseInt(sizeText, 16, 64)
		if err != nil || size < 0 || size > 64<<20 {
			return total, nil, fmt.Errorf("%w: bad chunk size", errChunkFormat)
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(in, data); err != nil {
			return total, nil, errors.New("truncated chunk")
		}
		if signed {
			sum := sha256.Sum256(data)
			want := hex.EncodeToString(sign(s.key, "AWS4-HMAC-SHA256-PAYLOAD\n"+s.date+"\n"+s.scope+"\n"+previous+"\n"+emptyHash+"\n"+hex.EncodeToString(sum[:])))
			if signature != want {
				return total, nil, errChunkSignature
			}
			previous = want
		}
		if size == 0 {
			rest, err := io.ReadAll(io.LimitReader(in, 16<<10))
			trailers = map[string]string{}
			for _, line := range strings.Split(string(rest), "\n") {
				if name, value, ok := strings.Cut(line, ":"); ok {
					trailers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
				}
			}
			if err == nil && trailerSigned {
				want := hex.EncodeToString(sign(s.key, trailerStringToSign(s, previous, trailers)))
				if !hmac.Equal([]byte(want), []byte(trailers["x-amz-trailer-signature"])) {
					return total, nil, errTrailerSignature
				}
			}
			return total, trailers, err
		}
		if _, err := out.Write(data); err != nil {
			return total, nil, fmt.Errorf("%w: %v", errStore, err)
		}
		total += size
		if end, err := in.ReadString('\n'); err != nil || end != "\r\n" {
			return total, nil, fmt.Errorf("%w: missing chunk terminator", errChunkFormat)
		}
	}
}

func trailerStringToSign(s *signing, lastChunkSig string, trailers map[string]string) string {
	names := make([]string, 0, len(trailers))
	for name := range trailers {
		if name != "x-amz-trailer-signature" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var canonical strings.Builder
	for _, name := range names {
		canonical.WriteString(name + ":" + strings.Join(strings.Fields(trailers[name]), " ") + "\n")
	}
	sum := sha256.Sum256([]byte(canonical.String()))
	return "AWS4-HMAC-SHA256-TRAILER\n" + s.date + "\n" + s.scope + "\n" + lastChunkSig + "\n" + hex.EncodeToString(sum[:])
}

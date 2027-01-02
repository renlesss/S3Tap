# S3Tap

A local S3-compatible server for development that shows why a request was rejected.

Point your client at it and a rejected request tells you why:

<img src="docs/demo.gif" width="640" alt="aws s3 ls with a trailing space in the secret key fails with SignatureDoesNotMatch, and the hint says the secret has extra whitespace">

<img src="docs/hint.png" width="640" alt="The request inspector showing the hint above the canonical request and string-to-sign">

<img src="docs/requests.png" width="640" alt="The request log filtered to errors">

**Status: early development.** For local testing only, never for production. Don't give it real AWS credentials or session tokens, and use v0.5.2 or later: older versions stored or logged the session token.

## Quick start

Download a binary from [Releases](https://github.com/renlesss/S3Tap/releases/latest) (Linux, macOS, Windows, and Android in Termux):

```sh
curl -LO https://github.com/renlesss/S3Tap/releases/latest/download/s3tap-linux-amd64   # or -linux-arm64, -android-arm64, ...
chmod +x s3tap-linux-amd64
./s3tap-linux-amd64
```

Or install with Go 1.24+ (the binary is named `S3Tap`):

```sh
go install github.com/renlesss/S3Tap@latest
```

Or run from source:

```sh
git clone https://github.com/renlesss/S3Tap
cd S3Tap
go run .
```

S3 API: `http://127.0.0.1:9000`. Web UI (files and request inspector): `http://127.0.0.1:9001`.

```sh
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
aws --endpoint-url http://127.0.0.1:9000 s3 mb s3://demo
aws --endpoint-url http://127.0.0.1:9000 s3 cp README.md s3://demo/
```

SDK clients need path-style addressing (`forcePathStyle: true` in JavaScript).

## What it tells you

Rejected requests get a specific code (`AccessDenied`, `InvalidAccessKeyId`, `RequestTimeTooSkewed`, `SignatureDoesNotMatch`, `XAmzContentSHA256Mismatch`). Signature mismatches include the canonical request and string-to-sign, in the response, the log and the inspector.

On a mismatch S3Tap also re-signs the request with common client mistakes (stray whitespace in the secret, different `Host`, wrong path or query encoding, headers or paths changed by a proxy). If one of them reproduces your signature, the `Hint` field names it.

Signatures are checked strictly: `x-amz-*` headers that are sent but not signed are refused, the path must be signed URL-encoded, and `x-amz-checksum-*` headers and trailers are compared with the body. `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` uploads also verify `x-amz-trailer-signature`. Checksums in presigned URL queries are covered by the URL signature and not compared with the body, as on AWS.

Unsupported features answer `NotImplemented` and change nothing: bucket policy, CORS and lifecycle configuration, bucket encryption settings, SSE-C, Object Lock and similar. Conditional `DeleteObject`, appends and date conditions on copies are refused the same way. ACL calls are accepted and ignored.

ETag conditions are honoured on `PUT`, copies and `DeleteObjects`; ETag and date conditions on `GET` and `HEAD`.

Requests must name a local host (`localhost`, `*.localhost`, a loopback address or `host.docker.internal`), so that a website cannot reach S3Tap through DNS rebinding. Add other names with `-cors-origin`.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `127.0.0.1:9000` | S3 address, loopback only |
| `-ui` | `127.0.0.1:9001` | Inspector address, `""` disables it |
| `-data` | `./s3tap-data` | Storage directory |
| `-access-key`, `-secret-key` | `test` | Credentials |
| `-bucket` | | Buckets to create at startup, comma separated |
| `-cors-origin` | | Extra browser origins allowed, comma separated; localhost is always allowed |
| `-memory` | off | Keep objects in memory, write nothing to disk |
| `-region` | any | Refuse requests signed for another region |
| `-fail-match` | | Fail only requests matching this regexp on `METHOD /path?query`, e.g. `partNumber=2` or `^DELETE ` |
| `-latency` | `0` | Delay per request, e.g. `500ms` |
| `-fail-rate` | `0` | Share of requests failed with 503, 0 to 1 |

## In Go tests

```go
s, _ := tap.New(tap.Options{Buckets: []string{"demo"}}) // in memory, credentials test/test
ts := httptest.NewServer(s.S3())
defer ts.Close()
// point your client at ts.URL, then inspect s.Requests()
```

Import `github.com/renlesss/S3Tap/tap`.

## In CI (GitHub Actions)

No account or token needed. Steps for an `ubuntu-latest` job:

```yaml
- name: Start S3Tap
  run: |
    curl -fsSLO https://github.com/renlesss/S3Tap/releases/download/v0.5.3/s3tap-linux-amd64
    chmod +x s3tap-linux-amd64
    ./s3tap-linux-amd64 -memory -bucket demo -ui "" > s3tap.log 2>&1 &
    timeout 30 sh -c 'until curl -s 127.0.0.1:9000 >/dev/null; do sleep 1; done'

- name: Test
  env:
    AWS_ACCESS_KEY_ID: test
    AWS_SECRET_ACCESS_KEY: test
    AWS_DEFAULT_REGION: us-east-1
  run: aws --endpoint-url http://127.0.0.1:9000 s3 ls s3://demo # replace with your tests

- name: Show why requests were rejected
  if: failure()
  run: cat s3tap.log
```

## Request log

The web UI can filter to errors, export the log as JSON and copy a request as a `curl` command. The command reads credentials from the environment and needs the body in `BODY_FILE`.

## Tests

With the server running with default flags:

```sh
pip install boto3 && python test_boto.py
npm i --no-save @aws-sdk/client-s3 && node test_js.mjs
```

## Where S3Tap is more lenient than AWS

A request that passes here can still fail on AWS:

- `host` does not have to be signed, the credential scope is not validated, and a missing `x-amz-content-sha256` or an unknown `STREAMING-` value is accepted.
- Multipart: parts may be listed out of order or be smaller than 5 MB, and the checksum of the whole object is not verified.
- SSE-S3 and SSE-KMS headers are accepted and nothing is encrypted. Unknown ACLs and storage classes are accepted too.

## Limitations

- On disk, objects are plain files. Keys with `.`, `..`, `//` or a leading or trailing slash are refused, one name cannot be both a file and a folder, and each part of a key is limited by the file system (255 bytes). `-memory` accepts all of these.
- Files you add to the data directory by hand are not listed or readable. Upload them through S3Tap.
- Unfinished multipart uploads are lost on restart.
- `MaxKeys=0` returns every key, and `ListMultipartUploads` answers `NoSuchUpload` for a bucket that never had one.
- Presigned POST (browser form uploads) is not supported; use presigned PUT.
- Signature Version 2 and SigV4a are not supported.
- Older `curl` versions (seen with 8.5.0) sign `= + ( )` in a path unencoded and are rejected: encode them in the URL.
- The web UI uploads, downloads, deletes and copies presigned links. It has no login, so any program on your machine can read and change the files through it.

Made by [renlesss](https://github.com/renlesss), with some AI help. Bug reports are very welcome.

Built on [gofakes3](https://github.com/johannesboyne/gofakes3) (MIT).

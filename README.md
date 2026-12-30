# S3Tap

A local S3-compatible server for development that shows why a request was rejected.

**Status: early development.** For local testing only, never for production.

## Quick start

Requires Go 1.24+.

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

Unsupported features (bucket policy, CORS rules, lifecycle, encryption, object lock and similar) answer `NotImplemented` and change nothing. ACL calls are accepted and ignored. Conditional deletes, appends and date conditions on copies are refused the same way.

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

## Request log

The web UI can filter to errors, export the log as JSON and copy a request as a `curl` command. The command reads credentials from the environment and needs the body in `BODY_FILE`.

## Tests

With the server running with default flags:

```sh
pip install boto3 && python test_boto.py
npm i --no-save @aws-sdk/client-s3 && node test_js.mjs
```

## Limitations

- On disk, objects are plain files. Keys with `.`, `..`, `//` or a leading or trailing slash are refused, and one name cannot be both a file and a folder. `-memory` accepts them all.
- Presigned POST (browser form uploads) is not supported; use presigned PUT.
- Trailing checksums and trailer signatures in chunked uploads are not verified.
- Signature Version 2 and SigV4a are not supported.
- The web UI uploads, downloads, deletes and copies presigned links. It has no login, so any program on your machine can read and change the files through it.

Made by [renlesss](https://github.com/renlesss), with some AI help. Bug reports are very welcome

Built on [gofakes3](https://github.com/johannesboyne/gofakes3) (MIT).

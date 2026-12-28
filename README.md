# S3Tap

A local S3-compatible server for development that logs every request your app sends.

**Status: early development.** For local development and testing only, never for production.

## Quick start

Requires Go 1.24+.

```sh
git clone https://github.com/renlesss/S3Tap
cd S3Tap
go mod tidy
go run .
```

In another terminal (any credentials work):

```sh
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
aws --endpoint-url http://127.0.0.1:9000 s3 mb s3://demo
aws --endpoint-url http://127.0.0.1:9000 s3 cp README.md s3://demo/
aws --endpoint-url http://127.0.0.1:9000 s3 ls s3://demo/
```

SDK clients need **path-style** addressing (`forcePathStyle: true` in JavaScript).

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `127.0.0.1:9000` | Listen address |
| `-data` | `./s3tap-data` | Where objects are stored |

## Limitations

- Signatures and credentials are **not verified**: anyone who can reach the port can read and write. Keep it on `127.0.0.1`.
- No web UI yet.

## Roadmap

- [x] S3 API with on-disk storage
- [x] Request log
- [ ] SigV4 verification with canonical request diff
- [ ] Web UI with live request inspector
- [ ] Latency and failure simulation

Built on [gofakes3](https://github.com/johannesboyne/gofakes3) (MIT).

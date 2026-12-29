import assert from "node:assert";
import { Readable } from "node:stream";
import { S3Client, CreateBucketCommand, PutObjectCommand, GetObjectCommand } from "@aws-sdk/client-s3";

const s3 = new S3Client({ endpoint: "http://127.0.0.1:9000", region: "us-east-1", forcePathStyle: true,
  credentials: { accessKeyId: "test", secretAccessKey: "test" } });
const Bucket = "js-test";
await s3.send(new CreateBucketCommand({ Bucket })).catch((e) => { if (!/BucketAlready/.test(e.name)) throw e; });
for (const [Key, Body, extra] of [["a b+c.txt", "hello"], ["stream.txt", Readable.from([Buffer.from("hello")]), { ContentLength: 5 }]]) {
  await s3.send(new PutObjectCommand({ Bucket, Key, Body, ...extra }));
  const got = await s3.send(new GetObjectCommand({ Bucket, Key }));
  assert.equal(await got.Body.transformToString(), "hello");
  console.log("OK  ", Key);
}

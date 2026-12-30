import boto3, hashlib, hmac, os, time, datetime, urllib.request
from botocore.config import Config

URL = 'http://127.0.0.1:9000'

def client(key='test', secret='test'):
    return boto3.client('s3', endpoint_url=URL, aws_access_key_id=key, aws_secret_access_key=secret,
        region_name='us-east-1', config=Config(signature_version='s3v4', s3={'addressing_style': 'path'}))

s3 = client()
failed = 0

def check(name, f, expect=None):
    global failed
    try:
        f()
        got = None
    except urllib.error.HTTPError as e:
        got = e.read().decode()
    except Exception as e:
        got = str(e)
    ok = got is None if expect is None else got is not None and expect in got
    failed += not ok
    print('OK  ' if ok else 'FAIL', name, '' if ok else got)

def fetch(url, data=None, headers={}, method=None):
    return urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers, method=method)).read()

def same(a, b):
    assert a == b, 'content differs'

check('create bucket', lambda: 'boto-test' in [b['Name'] for b in s3.list_buckets()['Buckets']] or s3.create_bucket(Bucket='boto-test'))
check('put', lambda: s3.put_object(Bucket='boto-test', Key='a b+c.txt', Body=b'hello'))
check('get', lambda: same(s3.get_object(Bucket='boto-test', Key='a b+c.txt')['Body'].read(), b'hello'))
check('list', lambda: s3.list_objects_v2(Bucket='boto-test', Prefix='a b'))
big = os.urandom(10 * 1024 * 1024)
open('big.bin', 'wb').write(big)
check('multipart', lambda: s3.upload_file('big.bin', 'boto-test', 'big.bin'))
check('multipart content', lambda: same(s3.get_object(Bucket='boto-test', Key='big.bin')['Body'].read(), big))
os.remove('big.bin')

params = {'Bucket': 'boto-test', 'Key': 'a b+c.txt'}
check('presigned get', lambda: same(fetch(s3.generate_presigned_url('get_object', Params=params)), b'hello'))
put_url = s3.generate_presigned_url('put_object', Params={'Bucket': 'boto-test', 'Key': 'p.txt'})
check('presigned put', lambda: fetch(put_url, b'data', {'Content-Type': ''}, 'PUT'))
short = s3.generate_presigned_url('get_object', Params=params, ExpiresIn=1)
time.sleep(2)
check('expired url', lambda: fetch(short), 'expired')
check('wrong secret', lambda: client(secret='no').list_buckets(), 'SignatureDoesNotMatch')
check('wrong access key', lambda: client(key='no').list_buckets(), 'InvalidAccessKeyId')
check('unsigned', lambda: fetch(URL + '/'), 'not signed')

def signed(payload_hash, body, extra={}, skew=0):
    """Sign a PUT by hand, to send requests no SDK would."""
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=skew)
    date, day = now.strftime('%Y%m%dT%H%M%SZ'), now.strftime('%Y%m%d')
    headers = {'host': '127.0.0.1:9000', 'x-amz-content-sha256': payload_hash, 'x-amz-date': date, **extra}
    names = ';'.join(sorted(headers))
    canon = 'PUT\n/boto-test/raw\n\n' + ''.join(f'{k}:{headers[k]}\n' for k in sorted(headers)) + f'\n{names}\n{payload_hash}'
    mac = lambda k, d: hmac.new(k, d.encode(), hashlib.sha256).digest()
    key = b'AWS4test'
    for part in (day, 'us-east-1', 's3', 'aws4_request'):
        key = mac(key, part)
    scope = f'{day}/us-east-1/s3/aws4_request'
    sig = mac(key, f'AWS4-HMAC-SHA256\n{date}\n{scope}\n' + hashlib.sha256(canon.encode()).hexdigest()).hex()
    headers['Authorization'] = f'AWS4-HMAC-SHA256 Credential=test/{scope}, SignedHeaders={names}, Signature={sig}'
    if callable(body):
        body = body(key, date, scope, sig, mac)
    return fetch(URL + '/boto-test/raw', body, headers, 'PUT')

sha = lambda b: hashlib.sha256(b).hexdigest()
check('clock skew', lambda: signed(sha(b'x'), b'x', skew=3600), 'RequestTimeTooSkewed')
check('tampered body', lambda: signed(sha(b'good'), b'evil'), 'XAmzContentSHA256Mismatch')

def chunks(tamper):
    def build(key, date, scope, prev, mac):
        out = b''
        for data in (b'chunk-one,', b'chunk-two', b''):
            prev = mac(key, f'AWS4-HMAC-SHA256-PAYLOAD\n{date}\n{scope}\n{prev}\n{sha(b"")}\n{sha(data)}').hex()
            sent = data.upper() if tamper else data
            out += f'{len(data):x};chunk-signature={prev}\r\n'.encode() + sent + b'\r\n'
        return out
    return lambda: signed('STREAMING-AWS4-HMAC-SHA256-PAYLOAD', build,
        {'content-encoding': 'aws-chunked', 'x-amz-decoded-content-length': '19'})

check('signed chunks', chunks(False))
check('signed chunks content', lambda: same(s3.get_object(Bucket='boto-test', Key='raw')['Body'].read(), b'chunk-one,chunk-two'))
check('tampered chunk', chunks(True), 'chunk signature differs')
check('unsigned chunks + trailer', lambda: signed('STREAMING-UNSIGNED-PAYLOAD-TRAILER',
    b'5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n',
    {'content-encoding': 'aws-chunked', 'x-amz-decoded-content-length': '5'}))
check('unsigned chunks content', lambda: same(s3.get_object(Bucket='boto-test', Key='raw')['Body'].read(), b'hello'))
s3.put_object(Bucket='boto-test', Key='keep', Body=b'original')
check('retention refused', lambda: s3.put_object_retention(Bucket='boto-test', Key='keep', Retention={'Mode': 'GOVERNANCE', 'RetainUntilDate': datetime.datetime(2030, 1, 1)}), 'NotImplemented')
check('legal hold refused', lambda: s3.put_object_legal_hold(Bucket='boto-test', Key='keep', LegalHold={'Status': 'ON'}), 'NotImplemented')
check('object untouched', lambda: same(s3.get_object(Bucket='boto-test', Key='keep')['Body'].read(), b'original'))
check('delete policy refused', lambda: s3.delete_bucket_policy(Bucket='boto-test'), 'NotImplemented')
def copy_large():
    s3.put_object(Bucket='boto-test', Key='src9', Body=os.urandom(9 * 1024 * 1024))
    s3.copy({'Bucket': 'boto-test', 'Key': 'src9'}, 'boto-test', 'dst9')
    same(s3.get_object(Bucket='boto-test', Key='dst9')['Body'].read(), s3.get_object(Bucket='boto-test', Key='src9')['Body'].read())

check('large copy', copy_large)
check('small copy if-match', lambda: s3.copy_object(Bucket='boto-test', Key='c1', CopySource='boto-test/a b+c.txt',
    CopySourceIfMatch=s3.head_object(Bucket='boto-test', Key='a b+c.txt')['ETag']))
check('copy wrong etag', lambda: s3.copy_object(Bucket='boto-test', Key='c2', CopySource='boto-test/a b+c.txt', CopySourceIfMatch='"nope"'), 'PreconditionFailed')

def pages():
    for i in range(3):
        s3.put_object(Bucket='boto-test', Key=f'page/{i}', Body=b'x')
    got = [o['Key'] for p in s3.get_paginator('list_objects_v2').paginate(Bucket='boto-test', Prefix='page/', PaginationConfig={'PageSize': 1}) for o in p['Contents']]
    same(got, ['page/0', 'page/1', 'page/2'])
    assert s3.list_objects_v2(Bucket='boto-test', Prefix='page/', MaxKeys=1)['IsTruncated'], 'MaxKeys ignored'

check('pagination', pages)

def conditional_delete():
    s3.put_object(Bucket='boto-test', Key='keep', Body=b'original')
    s3.meta.events.register('before-call.s3.DeleteObject', lambda params, **_: params['headers'].update({'If-Match': '"nope"'}), unique_id='c')
    try:
        s3.delete_object(Bucket='boto-test', Key='keep')
    finally:
        s3.meta.events.unregister('before-call.s3.DeleteObject', unique_id='c')

check('conditional delete refused', conditional_delete, 'NotImplemented')
check('conditional delete kept object', lambda: same(s3.get_object(Bucket='boto-test', Key='keep')['Body'].read(), b'original'))
# A failed condition must not carry the object's checksum: the SDK would try to
# verify the error body against it and crash.
s3.put_object(Bucket='boto-test', Key='summed', Body=b'checksummed', ChecksumAlgorithm='CRC32')
tag = s3.head_object(Bucket='boto-test', Key='summed')['ETag']
read = lambda op, **cond: lambda: op(Bucket='boto-test', Key='summed', **cond)
past = datetime.datetime(2000, 1, 1)
check('get if-match fails', read(s3.get_object, IfMatch='"nope"'), 'PreconditionFailed')
check('get if-unmodified-since fails', read(s3.get_object, IfUnmodifiedSince=past), 'PreconditionFailed')
check('get if-none-match', read(s3.get_object, IfNoneMatch=tag), '304')
check('head if-match fails', read(s3.head_object, IfMatch='"nope"', ChecksumMode='ENABLED'), '412')
check('head if-none-match', read(s3.head_object, IfNoneMatch=tag, ChecksumMode='ENABLED'), '304')
check('get bad range', read(s3.get_object, Range='bytes=999-'), 'InvalidRange')
check('get missing key', lambda: s3.get_object(Bucket='boto-test', Key='nothing', IfMatch=tag), 'NoSuchKey')
check('get if-match', lambda: same(s3.get_object(Bucket='boto-test', Key='summed', IfMatch=tag)['Body'].read(), b'checksummed'))
check('foreign host', lambda: fetch(URL + '/', headers={'Host': 'evil.example'}), 'not allowed')
print('failed:', failed)

import boto3, os

def client(secret):
    return boto3.client('s3', endpoint_url='http://127.0.0.1:9000',
        aws_access_key_id='test', aws_secret_access_key=secret, region_name='us-east-1')

s3 = client('test')

def check(name, f):
    try:
        f()
        print('OK  ', name)
    except Exception as e:
        print('FAIL', name, '->', e)

def get():
    body = s3.get_object(Bucket='boto-test', Key='a b+c.txt')['Body'].read()
    assert body == b'hello', body

check('create bucket', lambda: s3.create_bucket(Bucket='boto-test'))
check('put', lambda: s3.put_object(Bucket='boto-test', Key='a b+c.txt', Body=b'hello'))
check('get', get)
check('list', lambda: s3.list_objects_v2(Bucket='boto-test', Prefix='a b'))
with open('big.bin', 'wb') as f:
    f.write(os.urandom(10 * 1024 * 1024))
check('multipart', lambda: s3.upload_file('big.bin', 'boto-test', 'big.bin'))
check('wrong secret (must FAIL)', lambda: client('wrong').list_buckets())
os.remove('big.bin')

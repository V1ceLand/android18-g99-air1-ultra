"""Resume validation of the already built direct-loader image, without rebuilding."""
import pathlib
import subprocess
import gzip
import shutil
import hashlib
import json

base=pathlib.Path(__file__).resolve().parent
image=base/'system-air1-directloader-debug.img'
wb='/mnt/d/Android18-GSI/port-air1/'
def wsl(args):
    r=subprocess.run(['wsl','-d','Ubuntu-24.04','--']+args,capture_output=True,check=True)
    return r.stdout

vd=wsl(['mktemp','-d','/tmp/air1-directverify-XXXXXX']).decode().strip()
wsl(['ln','-s',wb+image.name,vd+'/system.img'])
print(wsl(['python3','/mnt/d/Android18-GSI/references/avbtool.py','verify_image','--image',vd+'/system.img','--key',wb+'keys/air1-avb-development.pem']).decode(),flush=True)
print('Compressing validated image',flush=True)
gz=image.with_suffix('.img.gz')
assert not gz.exists()
with image.open('rb') as src,gzip.open(gz,'wb',compresslevel=1) as out:
    shutil.copyfileobj(src,out,8*1024*1024)
raw_hash=hashlib.file_digest(image.open('rb'),'sha256').hexdigest()
with gzip.open(gz,'rb') as src:
    assert hashlib.file_digest(src,'sha256').hexdigest()==raw_hash
report={'image':image.name,'bytes':image.stat().st_size,'sha256':raw_hash,
        'gzip_bytes':gz.stat().st_size,'gzip_sha256':hashlib.file_digest(gz.open('rb'),'sha256').hexdigest(),
        'e2fsck':0,'avb_verification':'PASS',
        'reason':'expdb confirms init mounton denial prevented patched loader execution',
        'status':'DIAGNOSTIC, NOT BOOT TESTED'}
(base/'dsu-directloader-candidate.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2),flush=True)

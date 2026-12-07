"""Local publication preparation. No device writes; private signing key stays outside export."""
import gzip, hashlib, json, os, pathlib, re, subprocess, sys, time
REPO=pathlib.Path(__file__).resolve().parents[1]
ASSETS=pathlib.Path(os.environ.get('AIR1_PUBLIC_ASSETS', str(REPO.parent/'android18-release-assets')))
ASSETS.mkdir(parents=True,exist_ok=True)
TEMP=ASSETS/'image-work'
TEMP.mkdir(exist_ok=True)
IMAGE=TEMP/'system.img'
SOURCE=pathlib.Path(r'D:\Android18-GSI\port-air1\system-air1-netd-sockopsgate-debug.img.gz')
KEY=pathlib.Path(r'D:\Android18-GSI\port-air1\keys\air1-avb-development.pem')
AVB=REPO/'references/avbtool.py'
os.environ['PATH']=r'C:\Program Files\Git\usr\bin'+os.pathsep+os.environ['PATH']
def run(args):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    if p.returncode: raise RuntimeError(p.stdout+p.stderr)
    return p.stdout+p.stderr
def wpath(p): return '/mnt/'+p.drive[0].lower()+str(p)[2:].replace('\\','/')
def debug(cmd,write=False):
    return run(['wsl','-d','Ubuntu-24.04','--','debugfs',*(['-w'] if write else []),'-R',cmd,wpath(IMAGE)])
class Throttled:
    def __init__(self,f): self.f=f; self.h=hashlib.sha256(); self.n=0; self.t=time.monotonic()
    def read(self,n=-1):
        data=self.f.read(n); self.h.update(data); self.n+=len(data)
        delay=self.n/(8*1024*1024)-(time.monotonic()-self.t)
        if delay>0: time.sleep(delay)
        return data
def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(4*1024*1024),b''): h.update(b)
    return h.hexdigest()
print('Decompressing verified source to C, D read limit 8 MiB/s',flush=True)
raw=hashlib.sha256()
with SOURCE.open('rb') as f, IMAGE.open('wb') as out:
    limited=Throttled(f)
    with gzip.GzipFile(fileobj=limited) as z:
        for b in iter(lambda:z.read(4*1024*1024),b''): out.write(b);raw.update(b)
assert limited.h.hexdigest()=='179c295b14fd4dacbf77bd8ca06942f34abcd77cff76ecbd6cc943159fb188a1'
assert raw.hexdigest()=='79d8bd96ac6ecfe233dd88fadf838e1a286b47d2f944c433e9834284206708db'
print('Source compressed and raw SHA256 verified',flush=True)
run([sys.executable,AVB,'erase_footer','--image',IMAGE])
keydump=TEMP/'excluded-adb-public-key.txt'
debug('dump /adb_keys '+wpath(keydump))
keybytes=keydump.read_bytes().strip().split()[0]
assert len(keybytes)>100
stat=debug('stat /adb_keys')
blocksize=int(re.search(r'Block size:\s*(\d+)',debug('stats')).group(1))
blocks=[int(x) for x in debug('blocks /adb_keys').splitlines()[0].split() if x.isdigit()]
assert blocks and len(blocks)<16,(stat,blocks)
with IMAGE.open('r+b') as out:
    for block in blocks: out.seek(block*blocksize);out.write(bytes(blocksize))
debug('rm /adb_keys',True)
assert 'File not found' in debug('stat /adb_keys')
keydump.unlink()
print('Removed adb_keys and zeroed its data blocks',flush=True)
run(['wsl','-d','Ubuntu-24.04','--','e2fsck','-fn',wpath(IMAGE)])
run([sys.executable,AVB,'add_hashtree_footer','--image',IMAGE,'--partition_name','system',
     '--partition_size','2105049088','--hash_algorithm','sha256','--do_not_generate_fec',
     '--algorithm','SHA256_RSA4096','--key',KEY,'--rollback_index','1793836800','--salt',
     '1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d',
     '--prop','com.android.build.system.os_version:17',
     '--prop','com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys',
     '--prop','com.android.build.system.security_patch:2026-11-05'])
verify=run([sys.executable,AVB,'verify_image','--image',IMAGE,'--key',KEY])
with IMAGE.open('rb') as f:
    tail=b''
    for b in iter(lambda:f.read(4*1024*1024),b''):
        assert keybytes not in tail+b,'ADB key remains in image'
        tail=b[-len(keybytes):]
print('Filesystem and AVB verified; removed key absent from all raw bytes',flush=True)
dest=ASSETS/'system-air1-android18-public-experimental.img.gz'
h=hashlib.sha256()
with IMAGE.open('rb') as f,dest.open('wb') as out:
    with gzip.GzipFile(filename='',fileobj=out,mode='wb',compresslevel=1,mtime=0) as z:
        for b in iter(lambda:f.read(4*1024*1024),b''): z.write(b);h.update(b)
roundtrip=hashlib.sha256()
with gzip.open(dest,'rb') as f:
    for b in iter(lambda:f.read(4*1024*1024),b''): roundtrip.update(b)
assert roundtrip.hexdigest()==h.hexdigest()
report={'source_boot_tested_sha256':raw.hexdigest(),'public_raw_sha256':h.hexdigest(),
        'public_raw_bytes':IMAGE.stat().st_size,'gzip_filename':dest.name,'gzip_bytes':dest.stat().st_size,
        'gzip_sha256':digest(dest),'changes':['zero adb_keys data blocks','unlink adb_keys','regenerate AVB hashtree and signature'],
        'e2fsck':'PASS','avb_verification':'PASS: SHA256_RSA4096 vbmeta and system sha256 hashtree',
        'avb_rollback_index':1793836800,'avb_build_properties_preserved':True,'removed_adb_key_scan':'ABSENT',
        'gzip_roundtrip':'PASS','runtime_boot_tested':False,
        'runtime_note':'Original image boot-tested; public sanitized derivative has not been boot-tested. Phone installation was cancelled.'}
(REPO/'reports/public-image-validation.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps(report,indent=2),flush=True)

"""Validate, sign and compress an isolated candidate using native Windows AVB tools."""
import gzip
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

B=pathlib.Path(__file__).resolve().parent
def finish(image, tag, details, compress=True):
    avb=B.parent/'references/avbtool.py'
    env=dict(os.environ)
    env['PATH']=r'C:\Program Files\Git\usr\bin'+os.pathsep+env['PATH']
    def run(args):
        r=subprocess.run(args,capture_output=True,env=env)
        if r.returncode:
            raise RuntimeError(r.stderr.decode(errors='replace'))
        return r.stdout
    print('Signing candidate',flush=True)
    run([sys.executable,str(avb),'add_hashtree_footer','--image',str(image),
         '--partition_name','system','--partition_size','2105049088',
         '--hash_algorithm','sha256','--do_not_generate_fec','--algorithm','SHA256_RSA4096',
         '--key',str(B/'keys/air1-avb-development.pem'),'--rollback_index','1793836800',
         '--salt','1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d',
         '--prop','com.android.build.system.os_version:17',
         '--prop','com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys',
         '--prop','com.android.build.system.security_patch:2026-11-05'])
    run(['wsl','-d','Ubuntu-24.04','--','e2fsck','-fn','/mnt/d/Android18-GSI/port-air1/'+image.name])
    verify=B/('verify-'+tag)
    verify.mkdir(exist_ok=True)
    alias=verify/'system.img'
    assert not alias.exists()
    os.link(image,alias)
    print(run([sys.executable,str(avb),'verify_image','--image',str(alias),'--key',str(B/'keys/air1-avb-development.pem')]).decode(),flush=True)
    if not compress:
        report={'image':image.name,'bytes':image.stat().st_size,
                'sha256':hashlib.file_digest(image.open('rb'),'sha256').hexdigest(),
                'e2fsck':0,'avb_verification':'PASS','status':'NOT BOOT TESTED',**details}
        (B/('dsu-'+tag+'-candidate.json')).write_text(json.dumps(report,indent=2))
        print(json.dumps(report,indent=2),flush=True)
        return report
    print('Compressing and validating full decompression',flush=True)
    gz=image.with_suffix('.img.gz')
    with image.open('rb') as src,gzip.open(gz,'wb',compresslevel=1) as out:
        shutil.copyfileobj(src,out,8*1024*1024)
    digest=hashlib.file_digest(image.open('rb'),'sha256').hexdigest()
    with gzip.open(gz,'rb') as src:
        assert hashlib.file_digest(src,'sha256').hexdigest()==digest
    report={'image':image.name,'bytes':image.stat().st_size,'sha256':digest,
            'gzip_bytes':gz.stat().st_size,'gzip_sha256':hashlib.file_digest(gz.open('rb'),'sha256').hexdigest(),
            'e2fsck':0,'avb_verification':'PASS','status':'NOT BOOT TESTED',**details}
    (B/('dsu-'+tag+'-candidate.json')).write_text(json.dumps(report,indent=2))
    print(json.dumps(report,indent=2),flush=True)

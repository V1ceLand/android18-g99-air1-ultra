"""Read-only verified backup of the current Evolution X before preparing an upgrade."""
import gzip
import hashlib
import json
import pathlib
import subprocess
import sys
import time
from root_probe import root

B=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parent.parent/'backup-evox-11.7-before-12.4'
B.mkdir(exist_ok=True)
manifest={'purpose':'Rollback of currently installed Evolution X 11.7; no userdata wipe authorized',
          'build':root('getprop ro.evolution.build.version').decode().strip(),'images':[]}
assert manifest['build'].startswith('EvolutionX-16.0-20260530--11.7')
assert root('getprop sys.boot_completed').strip()==b'1'
assert b'uid=0(root)' in root('id')
for name,device in [('system_a','/dev/block/mapper/system_a'),
                    ('boot_a','/dev/block/by-name/boot_a'),
                    ('vbmeta_a','/dev/block/by-name/vbmeta_a'),
                    ('vbmeta_system_a','/dev/block/by-name/vbmeta_system_a')]:
    dest=B/(name+'.img.gz')
    assert not dest.exists(),dest
    size=int(root('blockdev --getsize64 '+device).strip())
    digest=root('sha256sum '+device,timeout=120).decode().split()[0]
    print('Backing up',name,size,'bytes',flush=True)
    partial=dest.with_suffix(dest.suffix+'.partial')
    assert not partial.exists()
    process=subprocess.Popen(['adb','exec-out',"/debug_ramdisk/su -c 'gzip -1 -c "+device+" 2>/dev/null'"],
                             stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    started=time.monotonic()
    transferred=0
    try:
        with partial.open('wb') as out:
            while chunk:=process.stdout.read(1024*1024):
                out.write(chunk)
                transferred+=len(chunk)
                delay=transferred/(4*1024*1024)-(time.monotonic()-started)
                if delay>0:
                    time.sleep(delay)
                if time.monotonic()-started>1200:
                    raise TimeoutError('Backup time limit exceeded')
        assert process.wait(timeout=15)==0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
    partial.rename(dest)
    actual=hashlib.sha256()
    count=0
    with gzip.open(dest,'rb') as src:
        while chunk:=src.read(8*1024*1024):
            count+=len(chunk)
            actual.update(chunk)
    assert count==size and actual.hexdigest()==digest
    entry={'name':dest.name,'device':device,'raw_bytes':size,'raw_sha256':digest,
           'gzip_bytes':dest.stat().st_size,'gzip_sha256':hashlib.file_digest(dest.open('rb'),'sha256').hexdigest()}
    manifest['images'].append(entry)
    (B/'manifest.json').write_text(json.dumps(manifest,indent=2))
    print('Verified',name,digest,flush=True)
metadata=root('dd if=/dev/block/by-name/super bs=1048576 count=4 status=none',timeout=30)
assert len(metadata)==4*1048576
(B/'super-first-4MiB.bin').write_bytes(metadata)
(B/'lpdump.txt').write_bytes(root('lpdump /dev/block/by-name/super'))
manifest['super_first_4MiB_sha256']=hashlib.sha256(metadata).hexdigest()
manifest['status']='SYSTEM/BOOT/AVB BACKUPS VERIFIED; USERDATA NOT BACKED UP'
(B/'manifest.json').write_text(json.dumps(manifest,indent=2))
print(manifest['status'],flush=True)

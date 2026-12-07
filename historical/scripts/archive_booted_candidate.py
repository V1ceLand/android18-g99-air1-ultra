"""Preserve the image which completed a real-device boot, with a verified gzip archive."""
import gzip
import hashlib
import json
import pathlib
import shutil

B=pathlib.Path(__file__).resolve().parent
candidate=json.loads((B/'dsu-netd-sockopsgate-candidate.json').read_text())
image=B/candidate['image']
assert hashlib.file_digest(image.open('rb'),'sha256').hexdigest()==candidate['sha256']
archive=image.with_suffix('.img.gz')
assert not archive.exists()
print('Archiving the real-device booted image',flush=True)
with image.open('rb') as src,gzip.open(archive,'wb',compresslevel=1) as out:
    shutil.copyfileobj(src,out,8*1024*1024)
with gzip.open(archive,'rb') as src:
    assert hashlib.file_digest(src,'sha256').hexdigest()==candidate['sha256']
candidate.update({'status':'REAL DEVICE BOOT COMPLETED; SETTINGS OPENED',
    'gzip_bytes':archive.stat().st_size,
    'gzip_sha256':hashlib.file_digest(archive.open('rb'),'sha256').hexdigest(),
    'device':'IIIF150 Air1 Ultra',
    'build':'DP21.261120.006/17058340',
    'preview_sdk':'3801',
    'kernel':'5.10.269-android12-9-gca85c2b73fa0-ab16967604',
    'validation':'sys.boot_completed=1; surfaceflinger/netd/zygote running; Settings About phone rendered',
    'limits':['Experimental DSU single boot; no permanent system flash.',
              'Wi-Fi connectivity, cellular, cameras and battery life not fully tested.',
              'Sockops feature requiring kernel 5.15+ is not enabled on this 5.10 kernel.',
              'Kernelstats BTF/CO-RE programs are unavailable on this kernel.',
              'Official development build still reports release=17, SDK=37 and preview_sdk=3801; version properties were not spoofed.']})
(B/'android18-first-boot-result.json').write_text(json.dumps(candidate,indent=2))
print(json.dumps(candidate,indent=2),flush=True)

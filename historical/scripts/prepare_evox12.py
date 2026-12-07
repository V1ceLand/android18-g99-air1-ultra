"""Verify the upstream Evolution X archive and extract an unchanged GSI for inspection."""
import hashlib
import json
import lzma
import pathlib

base=pathlib.Path(__file__).resolve().parent.parent
source=base/'Evox-12.4-GSI_treble_arm64-ab-GAPPS-Official-20261201.img.xz'
dest=base/'evox-12.4'
dest.mkdir(exist_ok=True)
image=dest/'system.img'
expected='97807d3ad821df5fd0c1ba3c67402d4e5de3fdcf4afb230f7b2ab2906d4df821'
assert hashlib.file_digest(source.open('rb'),'sha256').hexdigest()==expected
assert not image.exists()
digest=hashlib.sha256()
count=0
last=0
with lzma.open(source,'rb') as src,image.open('wb') as out:
    while chunk:=src.read(8*1024*1024):
        out.write(chunk)
        digest.update(chunk)
        count+=len(chunk)
        if count-last>=512*1024*1024:
            print('Extracted MiB',count//1048576,flush=True)
            last=count
with image.open('rb') as f:
    f.seek(1080)
    assert f.read(2)==b'\x53\xef'
report={'release':'Evolution X 12.4 Android 17 QPR0',
        'url':'https://github.com/Doze-off/EvoX_treble/releases/tag/2026-12-01',
        'xz_sha256':expected,'raw_bytes':count,'raw_sha256':digest.hexdigest(),
        'image':str(image),'status':'UNMODIFIED UPSTREAM GSI; NOT INSTALLED'}
(dest/'candidate.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2),flush=True)

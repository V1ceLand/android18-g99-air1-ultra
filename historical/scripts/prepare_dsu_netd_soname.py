"""Correct SONAME and its ELF version hash; produce a reversible DSU block delta."""
import base64
import hashlib
import json
import pathlib
import struct
import subprocess
from finish_dsu_candidate import finish

B=pathlib.Path(__file__).resolve().parent
src=B/'system-air1-netd510-debug.img'
dest=B/'system-air1-netd510-soname-debug.img'
before=json.loads((B/'dsu-netd510-candidate.json').read_text())
assert hashlib.file_digest(src.open('rb'),'sha256').hexdigest()==before['sha256']
lib=(B/'libnetd_air1.so').read_bytes()
needle=b'libnetd_updatable.so\0'
name=b'libnetd_air1.so\0'
assert lib.count(needle)==1
new=bytearray(lib.replace(needle,name+b'\0'*(len(needle)-len(name))))
def elf_hash(s):
    value=0
    for c in s:
        value=(value<<4)+c
        high=value&0xf0000000
        if high:
            value^=high>>24
        value&=~high
    return value
# The first version definition is the BASE version named by DT_SONAME.
assert struct.unpack_from('<HHHH',new,0xc90)==(1,1,1,1)
assert struct.unpack_from('<I',new,0xc98)[0]==elf_hash(needle[:-1])
struct.pack_into('<I',new,0xc98,elf_hash(name[:-1]))
changed=sorted({i//4096 for i,(a,b) in enumerate(zip(lib,new)) if a!=b})
(B/'libnetd_air1-soname.so').write_bytes(new)
blocks=[]
for logical in changed:
    command=['wsl','-d','Ubuntu-24.04','--','debugfs','-R',
             f'bmap /system/lib64/libnetd_air1.so {logical}','/mnt/d/Android18-GSI/port-air1/'+src.name]
    r=subprocess.run(command,capture_output=True,check=True)
    blocks.append((int(r.stdout.strip())*4096,logical))
fs_bytes=2071744512
regions=[]
with src.open('rb') as f:
    for off,size in [(off,4096) for off,logical in blocks]+[(fs_bytes,src.stat().st_size-fs_bytes)]:
        f.seek(off)
        regions.append((off,f.read(size)))
for (off,logical),(region_off,old) in zip(blocks,regions):
    assert off==region_off and old==lib[logical*4096:(logical+1)*4096]
backup=B/'netd-soname-before-regions.json'
assert not backup.exists()
backup.write_text(json.dumps({'before_sha256':before['sha256'],
    'regions':[{'offset':o,'bytes':base64.b64encode(b).decode()} for o,b in regions]}))
assert not dest.exists()
assert src.resolve().parent==B.resolve() and dest.resolve().parent==B.resolve()
src.rename(dest)
with dest.open('r+b') as f:
    for offset,logical in blocks:
        f.seek(offset)
        assert f.read(4096)==lib[logical*4096:(logical+1)*4096]
        f.seek(offset)
        f.write(new[logical*4096:(logical+1)*4096])
subprocess.run(['python',str(B.parent/'references/avbtool.py'),'erase_footer','--image',str(dest)],check=True)
report=finish(dest,'netd510-soname',{'change':'SONAME and ELF BASE version hash match DT_NEEDED',
    'before_sha256':before['sha256'],'original_gzip_backup':'system-air1-netd510-debug.img.gz'},compress=False)
bundle=B/'delta-netd510-soname'
bundle.mkdir(exist_ok=False)
entries=[]
with dest.open('rb') as f:
    for off,old in regions:
        f.seek(off)
        after=f.read(len(old))
        assert len(after)==len(old)
        for i in range(0,len(old),4096):
            a,b=old[i:i+4096],after[i:i+4096]
            if a==b:
                continue
            assert len(a)==4096 and len(b)==4096
            index=len(entries)
            old_name=f'{index:02d}-old.bin'
            new_name=f'{index:02d}-new.bin'
            (bundle/old_name).write_bytes(a)
            (bundle/new_name).write_bytes(b)
            entries.append({'offset':off+i,'bytes':4096,'old':old_name,'new':new_name,
                            'old_sha256':hashlib.sha256(a).hexdigest(),'new_sha256':hashlib.sha256(b).hexdigest()})
delta={'before_sha256':before['sha256'],'after_sha256':report['sha256'],
       'image_bytes':dest.stat().st_size,'entries':entries,'status':'PREPARED, NOT APPLIED'}
(bundle/'manifest.json').write_text(json.dumps(delta,indent=2))
print('Delta blocks:',len(entries),'bytes:',len(entries)*4096,flush=True)

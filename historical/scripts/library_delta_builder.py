"""Build a reversible signed block delta for a size-preserving system-library patch."""
import base64
import hashlib
import json
import pathlib
import subprocess
import sys
from finish_dsu_candidate import finish

B=pathlib.Path(__file__).resolve().parent
def build(tag,before_manifest,new_lib,details):
    before=json.loads((B/before_manifest).read_text())
    src=B/before['image']
    dest=B/('system-air1-'+tag+'-debug.img')
    assert hashlib.file_digest(src.open('rb'),'sha256').hexdigest()==before['sha256']
    def debug(cmd):
        r=subprocess.run(['wsl','-d','Ubuntu-24.04','--','debugfs','-R',cmd,
                          '/mnt/d/Android18-GSI/port-air1/'+src.name],capture_output=True,check=True)
        return r.stdout
    old_lib=debug('cat /system/lib64/libnetd_air1.so')
    assert len(old_lib)==len(new_lib)
    changed=sorted({i//4096 for i,(a,b) in enumerate(zip(old_lib,new_lib)) if a!=b})
    assert 0<len(changed)<=16
    blocks=[(int(debug(f'bmap /system/lib64/libnetd_air1.so {i}').strip())*4096,i) for i in changed]
    fs=2071744512
    regions=[]
    with src.open('rb') as f:
        for off,size in [(o,4096) for o,i in blocks]+[(fs,src.stat().st_size-fs)]:
            f.seek(off)
            regions.append((off,f.read(size)))
    for (off,i),(ro,old) in zip(blocks,regions):
        assert off==ro and old==old_lib[i*4096:(i+1)*4096]
    backup=B/(tag+'-before-regions.json')
    assert not backup.exists()
    backup.write_text(json.dumps({'before_sha256':before['sha256'],
        'regions':[{'offset':o,'bytes':base64.b64encode(b).decode()} for o,b in regions]}))
    assert not dest.exists() and src.resolve().parent==dest.resolve().parent==B.resolve()
    src.rename(dest)
    with dest.open('r+b') as f:
        for off,i in blocks:
            f.seek(off)
            assert f.read(4096)==old_lib[i*4096:(i+1)*4096]
            f.seek(off)
            f.write(new_lib[i*4096:(i+1)*4096])
    subprocess.run([sys.executable,str(B.parent/'references/avbtool.py'),'erase_footer','--image',str(dest)],check=True)
    report=finish(dest,tag,{'before_sha256':before['sha256'],**details},compress=False)
    bundle=B/('delta-'+tag)
    bundle.mkdir(exist_ok=False)
    entries=[]
    with dest.open('rb') as f:
        for off,old in regions:
            f.seek(off)
            new=f.read(len(old))
            assert len(new)==len(old)
            for i in range(0,len(old),4096):
                a,b=old[i:i+4096],new[i:i+4096]
                if a==b:
                    continue
                assert len(a)==len(b)==4096
                j=len(entries)
                on,nn=f'{j:02d}-old.bin',f'{j:02d}-new.bin'
                (bundle/on).write_bytes(a)
                (bundle/nn).write_bytes(b)
                entries.append({'offset':off+i,'bytes':4096,'old':on,'new':nn,
                    'old_sha256':hashlib.sha256(a).hexdigest(),'new_sha256':hashlib.sha256(b).hexdigest()})
    delta={'before_sha256':before['sha256'],'after_sha256':report['sha256'],
           'image_bytes':dest.stat().st_size,'entries':entries,'status':'PREPARED, NOT APPLIED'}
    (bundle/'manifest.json').write_text(json.dumps(delta,indent=2))
    print('Delta blocks',len(entries),'bytes',len(entries)*4096,flush=True)

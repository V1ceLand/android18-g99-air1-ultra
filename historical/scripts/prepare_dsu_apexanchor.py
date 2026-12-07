"""Anchor BPF device validation to the immutable APEX instead of a relocated executable."""
import capstone
import gzip
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys

B=pathlib.Path(__file__).resolve().parent
src=B/'system-air1-directloader-debug.img'
dest=B/'system-air1-apexanchor-debug.img'
wb='/mnt/d/Android18-GSI/port-air1/'
avb=B.parent/'references/avbtool.py'
env=dict(os.environ)
env['PATH']=r'C:\Program Files\Git\usr\bin'+os.pathsep+env['PATH']

def run(args):
    r=subprocess.run(args,capture_output=True,env=env)
    if r.returncode:
        raise RuntimeError(r.stderr.decode(errors='replace'))
    return r.stdout

def debug(cmd,image=src.name):
    return run(['wsl','-d','Ubuntu-24.04','--','debugfs','-R',cmd,wb+image])

old=debug('cat /system/bin/netbpfload-air1')
assert old==(B/'netbpfload-air1').read_bytes()
binary=bytearray(old)
md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
adrp=next(md.disasm(binary[0xc958:0xc95c],0xc958))
add=next(md.disasm(binary[0xc95c:0xc960],0xc95c))
assert adrp.mnemonic=='adrp' and adrp.op_str=='x0, #0x2000'
assert add.mnemonic=='add' and add.op_str=='x0, x0, #0x48a'
assert binary[0x248a:0x248a+len(b'/proc/self/exe\0')]==b'/proc/self/exe\0'
anchor=b'/apex/com.android.tethering/etc/bpf/mainline/offload.o\0'
assert binary[0x21ff:0x21ff+len(anchor)]==anchor
insn=struct.unpack_from('<I',binary,0xc95c)[0]
struct.pack_into('<I',binary,0xc95c,(insn & ~(0xfff<<10)) | (0x1ff<<10))
after=next(md.disasm(binary[0xc95c:0xc960],0xc95c))
assert after.mnemonic=='add' and after.op_str=='x0, x0, #0x1ff'
assert all(0xc95c<=i<0xc960 for i,(a,b) in enumerate(zip(old,binary)) if a!=b)
(B/'netbpfload-air1-apexanchor').write_bytes(binary)
assert not dest.exists()
shutil.copyfile(src,dest)
run([sys.executable,str(avb),'erase_footer','--image',str(dest)])
with dest.open('r+b') as out:
    for i in range((len(old)+4095)//4096):
        start=i*4096
        before=old[start:start+4096]
        after_block=binary[start:start+4096]
        if before==after_block:
            continue
        block=int(debug(f'bmap /system/bin/netbpfload-air1 {i}',dest.name).strip())
        out.seek(block*4096)
        assert out.read(len(before))==before
        out.seek(block*4096)
        out.write(after_block)
assert debug('cat /system/bin/netbpfload-air1',dest.name)==binary
print('Signing native Windows image',flush=True)
run([sys.executable,str(avb),'add_hashtree_footer','--image',str(dest),
     '--partition_name','system','--partition_size','2105049088',
     '--hash_algorithm','sha256','--do_not_generate_fec','--algorithm','SHA256_RSA4096',
     '--key',str(B/'keys/air1-avb-development.pem'),'--rollback_index','1793836800',
     '--salt','1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d',
     '--prop','com.android.build.system.os_version:17',
     '--prop','com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys',
     '--prop','com.android.build.system.security_patch:2026-11-05'])
run(['wsl','-d','Ubuntu-24.04','--','e2fsck','-fn',wb+dest.name])
# avbtool resolves the hashtree descriptor relative to a file named system.img.
verify=B/'verify-apexanchor'
verify.mkdir(exist_ok=True)
alias=verify/'system.img'
assert not alias.exists()
os.link(dest,alias)
print(run([sys.executable,str(avb),'verify_image','--image',str(alias),'--key',str(B/'keys/air1-avb-development.pem')]).decode(),flush=True)
print('Compressing and checking full decompression',flush=True)
gz=dest.with_suffix('.img.gz')
with dest.open('rb') as inp,gzip.open(gz,'wb',compresslevel=1) as out:
    shutil.copyfileobj(inp,out,8*1024*1024)
digest=hashlib.file_digest(dest.open('rb'),'sha256').hexdigest()
with gzip.open(gz,'rb') as inp:
    assert hashlib.file_digest(inp,'sha256').hexdigest()==digest
report={'image':dest.name,'bytes':dest.stat().st_size,'sha256':digest,
        'gzip_bytes':gz.stat().st_size,'gzip_sha256':hashlib.file_digest(gz.open('rb'),'sha256').hexdigest(),
        'patch_va':'0xc95c','old_reference':'/proc/self/exe','new_reference':anchor[:-1].decode(),
        'note':'The device comparison and BPF verifier remain active; anchor is an immutable file within the same Tethering APEX.',
        'e2fsck':0,'avb_verification':'PASS','status':'NOT BOOT TESTED'}
(B/'dsu-apexanchor-candidate.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2),flush=True)

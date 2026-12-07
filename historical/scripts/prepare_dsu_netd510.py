"""Adapt the two confirmed netd kernel-version guards, keeping runtime feature checks."""
import capstone
import hashlib
import pathlib
import shutil
import struct
import subprocess
import sys
from finish_dsu_candidate import finish

B=pathlib.Path(__file__).resolve().parent
src=B/'system-air1-apexanchor-debug.img'
dest=B/'system-air1-netd510-debug.img'
wb='/mnt/d/Android18-GSI/port-air1/'
def wsl(args):
    r=subprocess.run(['wsl','-d','Ubuntu-24.04','--']+args,capture_output=True)
    if r.returncode:
        raise RuntimeError(r.stderr.decode(errors='replace'))
    return r.stdout
def debug(cmd,image=src.name):
    return wsl(['debugfs','-R',cmd,wb+image])

lib=(B/'libnetd_updatable-original.so').read_bytes()
binary=bytearray(lib)
ph=struct.unpack_from('<Q',lib,32)[0]
sz,n=struct.unpack_from('<HH',lib,54)
segments=[struct.unpack_from('<IIQQQQQQ',lib,ph+i*sz) for i in range(n)]
def offset(va):
    s=next(s for s in segments if s[0]==1 and s[3]<=va<s[3]+s[5])
    return s[2]+va-s[3]
md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
patches=[]
for va,expected in [(0xa300,'w8, #0x50e'),(0xa344,'w8, #0x600')]:
    o=offset(va)
    before=next(md.disasm(binary[o:o+4],va))
    assert before.mnemonic=='cmp' and before.op_str==expected
    ins=struct.unpack_from('<I',binary,o)[0]
    struct.pack_into('<I',binary,o,(ins&~(0xfff<<10))|(0x509<<10))
    after=next(md.disasm(binary[o:o+4],va))
    assert after.mnemonic=='cmp' and after.op_str=='w8, #0x509'
    patches.append({'va':hex(va),'before':expected,'after':after.op_str})
allowed={offset(v)+j for v in [0xa300,0xa344] for j in range(4)}
assert all(i in allowed for i,(a,b) in enumerate(zip(lib,binary)) if a!=b)
(B/'libnetd_air1.so').write_bytes(binary)
old=debug('cat /system/bin/netd')
assert old==(B/'netd-original').read_bytes()
needle=b'libnetd_updatable.so\0'
replacement=b'libnetd_air1.so\0'
assert old.count(needle)==1
new=old.replace(needle,replacement+b'\0'*(len(needle)-len(replacement)))
assert len(new)==len(old)
assert not dest.exists()
print('Copying verified BPF-success image',flush=True)
shutil.copyfile(src,dest)
subprocess.run([sys.executable,str(B.parent/'references/avbtool.py'),'erase_footer','--image',str(dest)],check=True)
with dest.open('r+b') as out:
    for i in range((len(old)+4095)//4096):
        start=i*4096
        before=old[start:start+4096]
        after=new[start:start+4096]
        if before==after:
            continue
        block=int(debug(f'bmap /system/bin/netd {i}',dest.name).strip())
        out.seek(block*4096)
        assert out.read(len(before))==before
        out.seek(block*4096)
        out.write(after)
assert debug('cat /system/bin/netd',dest.name)==new
(B/'system-lib-selabel.bin').write_bytes(b'u:object_r:system_lib_file:s0\0')
commands='\n'.join([
    'write '+wb+'libnetd_air1.so /system/lib64/libnetd_air1.so',
    'set_inode_field /system/lib64/libnetd_air1.so mode 0100644',
    'set_inode_field /system/lib64/libnetd_air1.so uid 0',
    'set_inode_field /system/lib64/libnetd_air1.so gid 0',
    'ea_set -f '+wb+'system-lib-selabel.bin /system/lib64/libnetd_air1.so security.selinux'])+'\n'
(B/'netd510-debugfs-commands.txt').write_text(commands)
wsl(['debugfs','-w','-f',wb+'netd510-debugfs-commands.txt',wb+dest.name])
assert debug('cat /system/lib64/libnetd_air1.so',dest.name)==binary
stat=debug('stat /system/lib64/libnetd_air1.so',dest.name)
assert b'0644' in stat and b'system_lib_file' in stat
finish(dest,'netd510',{'library_patches':patches,
    'library_sha256':hashlib.sha256(binary).hexdigest(),
    'netd_dt_needed':'libnetd_air1.so',
    'note':'Original signed APEX unchanged. Only netd uses the adapted copy. Version properties, BPF verifier and runtime feature probes preserved.'})

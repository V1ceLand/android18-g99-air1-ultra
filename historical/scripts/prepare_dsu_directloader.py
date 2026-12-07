"""Use a separate init service after expdb proved bind mounting was denied."""
import hashlib
import json
import pathlib
import shutil
import subprocess
import gzip

BASE = pathlib.Path(__file__).resolve().parent
SOURCE = BASE / 'system-air1-signed-debug.img'
DEST = BASE / 'system-air1-directloader-debug.img'
WBASE = '/mnt/d/Android18-GSI/port-air1/'
AVB = '/mnt/d/Android18-GSI/references/avbtool.py'

def wsl(args):
    r = subprocess.run(['wsl','-d','Ubuntu-24.04','--'] + args, capture_output=True)
    if r.returncode:
        raise RuntimeError(r.stderr.decode(errors='replace'))
    return r.stdout

def read(path, image=SOURCE.name):
    return wsl(['debugfs','-R','cat '+path,WBASE+image])

def patch(path, before, after):
    assert len(before)==len(after)
    with DEST.open('r+b') as out:
        for i in range((len(before)+4095)//4096):
            block=int(wsl(['debugfs','-R',f'bmap {path} {i}',WBASE+DEST.name]).strip())
            start=i*4096
            old=before[start:start+4096]
            out.seek(block*4096)
            assert out.read(len(old))==old
            out.seek(block*4096)
            out.write(after[start:start+4096])
    assert read(path,DEST.name)==after

old=read('/system/etc/init/netbpfload.rc')
new=old[:old.index(b'\n# ')]
mount=b'    mount none /system/bin/netbpfload-air1 /apex/com.android.tethering/bin/netbpfload bind\n'
assert new.count(mount)==1
new=new.replace(mount,b'')
assert new.count(b'    exec_start bpfloader\n')==1
new=new.replace(b'    exec_start bpfloader\n',b'    exec_start air1_bpfloader\n')
# Use the same credentials, limits and libraries as the APEX service.
# No SELinux permissive mode or BPF verifier bypass is introduced.
new+=b'''
service air1_bpfloader /system/bin/netbpfload-air1
    disabled
    capabilities CHOWN SYS_ADMIN NET_ADMIN SYSLOG
    group root graphics network_stack net_admin net_bw_acct net_bw_stats net_raw system
    user root
    file /dev/kmsg w
    setenv LD_LIBRARY_PATH /apex/com.android.tethering/lib64
    rlimit memlock 1073741824 1073741824
    oneshot
    reboot_on_failure reboot,air1-bpfloader-failed
    updatable
'''
assert len(new)<len(old)
new+=b'#'+b' '*(len(old)-len(new)-2)+b'\n'
props=read('/system/build.prop')
secure=props.replace(b'ro.secure=0\n',b'ro.secure=1\n').replace(b'ro.adb.secure=0\n',b'ro.adb.secure=1\n')
assert secure!=props and b'ro.debuggable=1\n' in secure
assert b'ro.build.version.preview_sdk=3801\n' in secure
assert not DEST.exists(), DEST
print('Copying verified source',flush=True)
shutil.copyfile(SOURCE,DEST)
wsl(['python3',AVB,'erase_footer','--image',WBASE+DEST.name])
patch('/system/etc/init/netbpfload.rc',old,new)
patch('/system/build.prop',props,secure)
(BASE/'directloader-netbpfload.rc').write_bytes(new)
print('Rebuilding signed hashtree',flush=True)
wsl(['python3',AVB,'add_hashtree_footer','--image',WBASE+DEST.name,
     '--partition_name','system','--partition_size','2105049088',
     '--hash_algorithm','sha256','--do_not_generate_fec','--algorithm','SHA256_RSA4096',
     '--key',WBASE+'keys/air1-avb-development.pem','--rollback_index','1793836800',
     '--salt','1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d',
     '--prop','com.android.build.system.os_version:17',
     '--prop','com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys',
     '--prop','com.android.build.system.security_patch:2026-11-05'])
check=subprocess.run(['wsl','-d','Ubuntu-24.04','--','e2fsck','-fn',WBASE+DEST.name],capture_output=True)
assert check.returncode==0,check.stderr
verify_dir=wsl(['mktemp','-d','/tmp/air1-directverify-XXXXXX']).decode().strip()
wsl(['ln','-s',WBASE+DEST.name,verify_dir+'/system.img'])
wsl(['python3',AVB,'verify_image','--image',verify_dir+'/system.img','--key',WBASE+'keys/air1-avb-development.pem'])
print('Compressing validated image',flush=True)
gz=DEST.with_suffix('.img.gz')
with DEST.open('rb') as src,gzip.open(gz,'wb',compresslevel=1) as out:
    shutil.copyfileobj(src,out,8*1024*1024)
raw_hash=hashlib.file_digest(DEST.open('rb'),'sha256').hexdigest()
with gzip.open(gz,'rb') as src:
    assert hashlib.file_digest(src,'sha256').hexdigest()==raw_hash
report={'image':DEST.name,'bytes':DEST.stat().st_size,'sha256':raw_hash,
        'gzip_bytes':gz.stat().st_size,'gzip_sha256':hashlib.file_digest(gz.open('rb'),'sha256').hexdigest(),
        'e2fsck':check.returncode,'avb_verification':'PASS',
        'reason':'expdb confirms init mounton denial prevented patched loader execution',
        'status':'DIAGNOSTIC, NOT BOOT TESTED'}
(BASE/'dsu-directloader-candidate.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2),flush=True)

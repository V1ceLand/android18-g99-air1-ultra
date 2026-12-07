"""Apply six verified blocks only to an inactive, hash-identified DSU mapping."""
import hashlib
import json
import pathlib
import subprocess
import sys
from root_probe import root

B=pathlib.Path(__file__).resolve().parent
tag=sys.argv[1] if len(sys.argv)>1 else 'netd510-soname'
assert tag.replace('-','').isalnum()
bundle=B/('delta-'+tag)
delta=json.loads((bundle/'manifest.json').read_text())
mapping=json.loads((B.parent/'diagnostics/root-dsu-readonly-map.json').read_text())
lp=json.loads((B.parent/'diagnostics/root-dsu-extents.json').read_text())
candidate=json.loads((B/('dsu-'+tag+'-candidate.json')).read_text())
assert candidate['sha256']==delta['after_sha256']
assert mapping['verified_sha256']==delta['before_sha256']
assert root('getprop sys.boot_completed').strip()==b'1'
assert root('getprop ro.build.version.preview_sdk').strip()==b'0'
assert b'disabled' in root('gsi_tool status')
def metadata_ok():
    assert root('sha256sum /metadata/gsi/dsu/dsu/lp_metadata').decode().split()[0]==lp['metadata_sha256']
metadata_ok()
assert root('dmctl getpath '+mapping['name']).decode().strip()==mapping['path']
assert int(root('blockdev --getro '+mapping['path']).strip())==1
assert root('sha256sum '+mapping['path'],timeout=60).decode().split()[0]==delta['before_sha256']
assert 1<=len(delta['entries'])<=64
for e in delta['entries']:
    assert e['bytes']==4096 and e['offset']%4096==0
    assert 0<=e['offset']<=delta['image_bytes']-4096
    for kind in ['old','new']:
        assert hashlib.sha256((bundle/e[kind]).read_bytes()).hexdigest()==e[kind+'_sha256']

remote='/data/local/tmp/air1-dsu-delta-'+tag
assert b'EXISTS' not in root('test -e '+remote+' && echo EXISTS')
subprocess.run(['adb','push',str(bundle),remote],check=True)
name='air1_dsu_system_patch'
assert '/dev/block/' not in root('dmctl getpath '+name).decode()
part=next(p for p in lp['partitions'] if p['name']=='system_gsi')
assert part['bytes']==delta['image_bytes']==2105049088
assert len(lp['devices'])==1 and lp['devices'][0]['name']=='userdata'
assert int(root('blockdev --getsize64 /dev/block/by-name/userdata').strip())==lp['devices'][0]['size']
args=['create',name]
for e in part['extents']:
    args+=['linear',str(e['sector']),str(e['length']),'/dev/block/by-name/userdata',str(e['physical_sector'])]
table=B/'dsu-system-patch-table.txt'
table.write_text(' '.join(args)+'\n')
subprocess.run(['adb','push',str(table),'/data/local/tmp/air1-dsu-system-patch-table.txt'],check=True)
created=False
try:
    root('sync')
    metadata_ok()
    root('dmctl -f /data/local/tmp/air1-dsu-system-patch-table.txt')
    created=True
    path=root('dmctl getpath '+name).decode().strip()
    assert path.startswith('/dev/block/dm-')
    assert int(root('blockdev --getro '+path).strip())==0
    assert int(root('blockdev --getsize64 '+path).strip())==delta['image_bytes']
    assert root('sha256sum '+path,timeout=60).decode().split()[0]==delta['before_sha256']
    for e in delta['entries']:
        cmd=f'dd if={path} bs=4096 skip={e["offset"]//4096} count=1 status=none | sha256sum'
        assert root(cmd).decode().split()[0]==e['old_sha256']
    metadata_ok()
    def write(which):
        commands=['set -e']
        for e in delta['entries']:
            commands.append(f'dd if={remote}/{e[which]} of={path} bs=4096 seek={e["offset"]//4096} count=1 conv=notrunc,fsync status=none')
        commands.append('sync')
        root('; '.join(commands))
    write('new')
    actual=root('sha256sum '+path,timeout=60).decode().split()[0]
    if actual!=delta['after_sha256']:
        write('old')
        restored=root('sha256sum '+path,timeout=60).decode().split()[0]
        assert restored==delta['before_sha256'],('ROLLBACK HASH FAILED',restored)
        raise RuntimeError('New hash failed; all original blocks restored and verified')
    metadata_ok()
    report={'before_sha256':delta['before_sha256'],'verified_after_sha256':actual,
            'changed_blocks':len(delta['entries']),'bytes_written':len(delta['entries'])*4096,
            'target':'inactive DSU system_gsi only','status':'APPLIED AND FULL IMAGE HASH VERIFIED, NOT BOOT TESTED'}
    (B.parent/('diagnostics/root-dsu-'+tag+'-applied.json')).write_text(json.dumps(report,indent=2))
    print(json.dumps(report,indent=2),flush=True)
finally:
    if created:
        print(root('dmctl delete '+name).decode(),flush=True)
    print(root('dmctl delete '+mapping['name']).decode(),flush=True)

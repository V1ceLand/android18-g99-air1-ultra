"""Create a read-only view of the existing DSU system extents and verify its full hash."""
import json
import pathlib
import subprocess
import sys
from root_probe import root

B=pathlib.Path(__file__).resolve().parent
data=json.loads((B.parent/'diagnostics/root-dsu-extents.json').read_text())
expected=json.loads((B/(sys.argv[1] if len(sys.argv)>1 else 'dsu-netd510-candidate.json')).read_text())['sha256']
metadata_hash=root('sha256sum /metadata/gsi/dsu/dsu/lp_metadata').decode().split()[0]
assert metadata_hash==data['metadata_sha256']
assert root('getprop sys.boot_completed').strip()==b'1'
assert root('getprop ro.build.version.preview_sdk').strip()==b'0'
assert b'disabled' in root('gsi_tool status')
device='/dev/block/by-name/userdata'
assert len(data['devices'])==1 and data['devices'][0]['name']=='userdata'
assert int(root('blockdev --getsize64 '+device).strip())==data['devices'][0]['size']
p=next(p for p in data['partitions'] if p['name']=='system_gsi')
assert p['bytes']==2105049088
name='air1_dsu_system_diag'
existing=root('dmctl getpath '+name).decode().strip()
assert '/dev/block/' not in existing, existing
args=['create',name,'-ro']
for e in p['extents']:
    args+=['linear',str(e['sector']),str(e['length']),device,str(e['physical_sector'])]
table=B/'dsu-system-readonly-table.txt'
table.write_text(' '.join(args)+'\n')
subprocess.run(['adb','push',str(table),'/data/local/tmp/air1-dsu-system-readonly-table.txt'],check=True)
print(root('dmctl -f /data/local/tmp/air1-dsu-system-readonly-table.txt').decode(),flush=True)
path=root('dmctl getpath '+name).decode().strip()
assert path.startswith('/dev/block/dm-')
assert int(root('blockdev --getro '+path).strip())==1
assert int(root('blockdev --getsize64 '+path).strip())==p['bytes']
actual=root('sha256sum '+path,timeout=60).decode().split()[0]
assert actual==expected,(actual,expected)
report={'name':name,'path':path,'read_only':True,'bytes':p['bytes'],'verified_sha256':actual,
        'metadata_sha256':metadata_hash,'status':'READ ONLY, NO DISK WRITES'}
(B.parent/'diagnostics/root-dsu-readonly-map.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2),flush=True)

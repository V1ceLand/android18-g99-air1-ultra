"""Capture the MediaTek boot-failure log after a verified return to the main OS."""
import pathlib
import subprocess
import sys
import time
from root_probe import root

tag=sys.argv[1]
assert tag.replace('-','').isalnum()
base=pathlib.Path(__file__).resolve().parent.parent/'diagnostics'
dest=base/('root-'+tag+'-expdb.img')
tmp=dest.with_suffix('.partial')
for _ in range(30):
    try:
        state=root('id; getprop sys.boot_completed; getprop ro.build.version.preview_sdk',timeout=5).decode().replace('\r','')
        if 'uid=0(root)' not in state or '\n1\n0\n' not in state:
            time.sleep(2)
            continue
        with tmp.open('wb') as out:
            result=subprocess.run(['adb','exec-out',"/debug_ramdisk/su -c 'dd if=/dev/block/by-name/expdb bs=1048576 status=none 2>/dev/null'"],stdout=out,stderr=subprocess.PIPE,timeout=30)
        if tmp.stat().st_size==134217728:
            tmp.replace(dest)
            print(str(dest)+' '+str(dest.stat().st_size),flush=True)
            break
    except subprocess.TimeoutExpired:
        pass
    time.sleep(2)
else:
    raise SystemExit('Main OS root was not ready; no valid capture saved')

"""Add bounded early USB diagnostics before the existing BPF experiment."""
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

BASE = pathlib.Path(__file__).resolve().parent
SOURCE = BASE / "system-air1-loader510-debug.img"
DEST = BASE / "system-air1-earlyadb-debug.img"
AVB = BASE.parent / "references/avbtool.py"
WSL_SOURCE = "/mnt/d/Android18-GSI/port-air1/system-air1-loader510-debug.img"


def debugfs(command):
    return subprocess.run(["wsl", "-d", "Ubuntu-24.04", "--", "debugfs", "-R",
                           command, WSL_SOURCE], capture_output=True, check=True).stdout


path = "/system/etc/init/netbpfload.rc"
old = debugfs("cat " + path)
lines = old.splitlines(keepends=True)
rc = lines[0] + b"".join(line for line in lines[1:]
                          if line.strip() and not line.lstrip().startswith(b"#"))
needle = b"    mount none /system/bin/netbpfload-air1"
assert rc.count(needle) == 1
early = b"""    write /config/usb_gadget/g1/UDC none
    rm /config/usb_gadget/g1/configs/b.1/f1
    rm /config/usb_gadget/g1/configs/b.1/f2
    rm /config/usb_gadget/g1/configs/b.1/f3
    write /config/usb_gadget/g1/bDeviceClass 0
    write /config/usb_gadget/g1/bDeviceSubClass 0
    write /config/usb_gadget/g1/bDeviceProtocol 0
    write /config/usb_gadget/g1/idVendor 0x0e8d
    write /config/usb_gadget/g1/idProduct 0x201c
    setprop sys.usb.config adb
    start adbd
    wait /dev/usb-ffs/adb/ep1 5
    write /config/usb_gadget/g1/configs/b.1/strings/0x409/configuration adb
    symlink /config/usb_gadget/g1/functions/ffs.adb /config/usb_gadget/g1/configs/b.1/f1
    write /config/usb_gadget/g1/UDC musb-hdrc
    setprop sys.usb.state adb
    wait /dev/air1_debug_delay 20
"""
new = rc.replace(needle, early + needle, 1)
assert len(new) < len(old)
new += b"#" + b" " * (len(old) - len(new) - 2) + b"\n"
assert len(new) == len(old)
assert new.startswith(b"# 2027 2 38 0 0 #")
assert b"exec_start bpfloader" in new and b"wait_for_prop bpf.progs_loaded 1" in new
if DEST.exists():
    raise SystemExit(f"Refusing to overwrite {DEST}")
print("Copying diagnostic image", flush=True)
shutil.copyfile(SOURCE, DEST)
subprocess.run([sys.executable, str(AVB), "erase_footer", "--image", str(DEST)], check=True)
with DEST.open("r+b") as image:
    for logical in range((len(old) + 4095) // 4096):
        physical = int(debugfs(f"bmap {path} {logical}").decode().strip())
        chunk = old[logical * 4096:(logical + 1) * 4096]
        image.seek(physical * 4096)
        assert image.read(len(chunk)) == chunk
        image.seek(physical * 4096)
        image.write(new[logical * 4096:(logical + 1) * 4096])
subprocess.run([sys.executable, str(AVB), "add_hashtree_footer", "--image", str(DEST),
                "--partition_name", "system", "--partition_size", str(SOURCE.stat().st_size),
                "--hash_algorithm", "sha256", "--do_not_generate_fec", "--algorithm", "NONE",
                "--salt", "1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d",
                "--prop", "com.android.build.system.os_version:17",
                "--prop", "com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys",
                "--prop", "com.android.build.system.security_patch:2026-11-05"], check=True)
report = {"image": DEST.name, "bytes": DEST.stat().st_size,
          "sha256": hashlib.file_digest(DEST.open("rb"), "sha256").hexdigest(),
          "change": "Bounded early USB setup from live init.usb.configfs.rc before BPF.",
          "usb_controller": "musb-hdrc", "usb_vid_pid": "0e8d:201c",
          "status": "DIAGNOSTIC - NOT BOOT TESTED"}
(BASE / "dsu-earlyadb-candidate.json").write_text(json.dumps(report, indent=2))
(BASE / "earlyadb-netbpfload.rc").write_bytes(new)
print(json.dumps(report, indent=2), flush=True)

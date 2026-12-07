"""Trust this PC's public ADB key in the isolated diagnostic OS only."""
import base64
import hashlib
import json
import pathlib
import subprocess
import sys

BASE = pathlib.Path(__file__).resolve().parent
IMAGE = BASE / "system-air1-earlyadb-debug.img"
WSL_IMAGE = "/mnt/d/Android18-GSI/port-air1/system-air1-earlyadb-debug.img"
AVB = BASE.parent / "references/avbtool.py"
key = pathlib.Path(r"C:\Users\USER\.android\adbkey.pub").read_bytes().strip() + b"\n"
assert len(base64.b64decode(key.split()[0])) == 524
(BASE / "diagnostic-adbkey.pub").write_bytes(key)
(BASE / "adb-key-selabel.bin").write_bytes(b"u:object_r:adb_keys_file:s0\0")
subprocess.run([sys.executable, str(AVB), "erase_footer", "--image", str(IMAGE)], check=True)
commands = [
    "rm /adb_keys",
    "write /mnt/d/Android18-GSI/port-air1/diagnostic-adbkey.pub /adb_keys",
    "set_inode_field /adb_keys mode 0100644",
    "set_inode_field /adb_keys uid 0",
    "set_inode_field /adb_keys gid 0",
    "ea_set -f /mnt/d/Android18-GSI/port-air1/adb-key-selabel.bin /adb_keys security.selinux",
]
for command in commands:
    subprocess.run(["wsl", "-d", "Ubuntu-24.04", "--", "debugfs", "-w", "-R",
                    command, WSL_IMAGE], capture_output=True, check=True)
result = subprocess.run(["wsl", "-d", "Ubuntu-24.04", "--", "debugfs", "-R",
                         "cat /adb_keys", WSL_IMAGE], capture_output=True, check=True)
assert result.stdout == key
subprocess.run([sys.executable, str(AVB), "add_hashtree_footer", "--image", str(IMAGE),
                "--partition_name", "system", "--partition_size", "2105049088",
                "--hash_algorithm", "sha256", "--do_not_generate_fec", "--algorithm", "NONE",
                "--salt", "1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d",
                "--prop", "com.android.build.system.os_version:17",
                "--prop", "com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys",
                "--prop", "com.android.build.system.security_patch:2026-11-05"], check=True)
report_path = BASE / "dsu-earlyadb-candidate.json"
report = json.loads(report_path.read_text())
report["sha256"] = hashlib.file_digest(IMAGE.open("rb"), "sha256").hexdigest()
report["adb_public_key_provisioned"] = True
report["note"] = "Only this PC's public key was provisioned in the blank DSU image; private key and primary OS unchanged."
report_path.write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2), flush=True)

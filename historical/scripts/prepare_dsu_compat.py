"""Create an isolated DSU compatibility experiment; never writes the phone."""
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

BASE = pathlib.Path(__file__).resolve().parent
SOURCE = BASE.parent / "inspect/system.img"
DEST = BASE / "system-air1-bpf37-debug.img"
WSL_SOURCE = "/mnt/d/Android18-GSI/inspect/system.img"
AVB = BASE.parent / "references/avbtool.py"


def debugfs(command):
    result = subprocess.run(["wsl", "-d", "Ubuntu-24.04", "--", "debugfs",
                             "-R", command, WSL_SOURCE], capture_output=True, check=True)
    return result.stdout


def patch_file(image, path, original, replacement):
    assert len(original) == len(replacement), path
    blocks = []
    for logical in range((len(original) + 4095) // 4096):
        value = debugfs(f"bmap {path} {logical}").decode().strip()
        assert re.fullmatch(r"\d+", value), value
        blocks.append(int(value))
    with image.open("r+b") as stream:
        for logical, physical in enumerate(blocks):
            old = original[logical * 4096:(logical + 1) * 4096]
            new = replacement[logical * 4096:(logical + 1) * 4096]
            stream.seek(physical * 4096)
            assert stream.read(len(old)) == old, (path, logical, physical)
            stream.seek(physical * 4096)
            stream.write(new)
    return {"path": path, "blocks": blocks, "bytes": len(original),
            "before_sha256": hashlib.sha256(original).hexdigest(),
            "after_sha256": hashlib.sha256(replacement).hexdigest()}


rc_path = "/system/etc/init/netbpfload.rc"
rc = debugfs("cat " + rc_path)
assert rc.startswith(b"# 2027 2 38 0 0 #"), rc[:100]
# This changes only the BPF subsystem compatibility profile, not Android's SDK,
# release, codename or build identity. Runtime validation is still required.
new_rc = rc.replace(b"# 2027 2 38 0 0 #", b"# 2026 2 37 0 0 #", 1)
props_path = "/system/build.prop"
props = debugfs("cat " + props_path)
new_props = props
for before, after in [(b"ro.secure=1\n", b"ro.secure=0\n"),
                      (b"ro.adb.secure=1\n", b"ro.adb.secure=0\n"),
                      (b"ro.debuggable=0\n", b"ro.debuggable=1\n")]:
    assert new_props.count(before) == 1, before
    new_props = new_props.replace(before, after)
# Reserve an existing comment line so file size, extents and xattrs stay intact.
comment = next(line for line in props.splitlines(keepends=True)
               if line.startswith(b"# https://issuetracker.google.com/issues/530305604"))
usb = b"persist.sys.usb.config=adb\n#"
assert len(usb) < len(comment)
new_props = new_props.replace(comment, usb + b" " * (len(comment) - len(usb) - 1) + b"\n", 1)
assert len(new_props) == len(props)
assert b"ro.build.version.sdk=37\n" in new_props
assert b"ro.build.version.preview_sdk=3801\n" in new_props

if DEST.exists():
    raise SystemExit(f"Refusing to overwrite existing candidate: {DEST}")
print("Copying original image", flush=True)
shutil.copyfile(SOURCE, DEST)
changes = [patch_file(DEST, rc_path, rc, new_rc),
           patch_file(DEST, props_path, props, new_props)]
print("Rebuilding the experimental image's own AVB hashtree", flush=True)
subprocess.run([sys.executable, str(AVB), "erase_footer", "--image", str(DEST)], check=True)
subprocess.run([sys.executable, str(AVB), "add_hashtree_footer", "--image", str(DEST),
                "--partition_name", "system", "--partition_size", str(SOURCE.stat().st_size),
                "--hash_algorithm", "sha256", "--do_not_generate_fec", "--algorithm", "NONE",
                "--salt", "1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d",
                "--prop", "com.android.build.system.os_version:17",
                "--prop", "com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys",
                "--prop", "com.android.build.system.security_patch:2026-11-05"], check=True)
report = {"image": DEST.name, "bytes": DEST.stat().st_size,
          "sha256": hashlib.file_digest(DEST.open("rb"), "sha256").hexdigest(),
          "changes": changes, "status": "EXPERIMENTAL - NOT BOOT TESTED",
          "limits": ["BPF profile 37.0 is a hypothesis; actual BPF programs and networking must be tested.",
                     "USB debugging has no authentication ONLY in this isolated DSU test image.",
                     "Unsigned AVB metadata is intended only for the already unlocked test device.",
                     "Main system, APEX signatures and Android version properties are preserved."]}
(BASE / "dsu-compat-candidate.json").write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2), flush=True)

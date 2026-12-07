"""Experimental loader adaptation, confined to a separate DSU image."""
import capstone
import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import sys

BASE = pathlib.Path(__file__).resolve().parent
ROOT = BASE.parent
SOURCE = BASE / "system-air1-bpf37-debug.img"
DEST = BASE / "system-air1-loader510-debug.img"
WSL_SOURCE = "/mnt/d/Android18-GSI/port-air1/system-air1-bpf37-debug.img"
WSL_DEST = "/mnt/d/Android18-GSI/port-air1/system-air1-loader510-debug.img"
AVB = ROOT / "references/avbtool.py"


def debugfs(command, image=WSL_SOURCE, writable=False):
    args = ["wsl", "-d", "Ubuntu-24.04", "--", "debugfs"]
    if writable:
        args.append("-w")
    result = subprocess.run(args + ["-R", command, image], capture_output=True, check=True)
    return result.stdout


original = (ROOT / "inspect/apex/bin/netbpfload").read_bytes()
binary = bytearray(original)
phoff = struct.unpack_from("<Q", binary, 32)[0]
phsize, phnum = struct.unpack_from("<HH", binary, 54)
segments = [struct.unpack_from("<IIQQQQQQ", binary, phoff + i * phsize)
            for i in range(phnum)]


def file_offset(va):
    for kind, flags, offset, virtual, physical, size, memsize, align in segments:
        if kind == 1 and virtual <= va < virtual + size:
            return offset + va - virtual
    raise ValueError(hex(va))


md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
patches = []
for va, expected in [(0x92A8, "w8, #0x50e"), (0x92D0, "w8, #0x600")]:
    offset = file_offset(va)
    before = next(md.disasm(binary[offset:offset + 4], va))
    assert before.mnemonic == "cmp" and before.op_str == expected, str(before)
    instruction = struct.unpack_from("<I", binary, offset)[0]
    instruction = (instruction & ~(0xFFF << 10)) | (0x509 << 10)
    struct.pack_into("<I", binary, offset, instruction)
    after = next(md.disasm(binary[offset:offset + 4], va))
    assert after.mnemonic == "cmp" and after.op_str == "w8, #0x509", str(after)
    patches.append({"va": hex(va), "before": before.op_str, "after": after.op_str})
assert len(binary) == len(original)
assert all(i in {file_offset(va) + j for va in [0x92A8, 0x92D0] for j in range(4)}
           for i, (a, b) in enumerate(zip(original, binary)) if a != b)
(BASE / "netbpfload-air1").write_bytes(binary)
(BASE / "bpfloader-selabel.bin").write_bytes(b"u:object_r:bpfloader_exec:s0\0")

path = "/system/etc/init/netbpfload.rc"
old_rc = debugfs("cat " + path)
assert old_rc.startswith(b"# 2026 2 37 0 0 #")
new_rc = old_rc.replace(b"# 2026 2 37 0 0 #", b"# 2027 2 38 0 0 #", 1)
comment = (b"    # 'exec_start' is synchronous, a successful bpfloader invocation will\n"
           b"    # result in 'bpf.progs_loaded' property being set to '1'.\n")
mount = (b"    mount none /system/bin/netbpfload-air1 /apex/com.android.tethering/bin/netbpfload bind\n"
         b"    start adbd\n    #")
assert new_rc.count(comment) == 1 and len(mount) < len(comment)
new_rc = new_rc.replace(comment, mount + b" " * (len(comment) - len(mount) - 1) + b"\n")
assert len(new_rc) == len(old_rc)

if DEST.exists():
    raise SystemExit(f"Refusing to overwrite {DEST}")
print("Copying candidate", flush=True)
shutil.copyfile(SOURCE, DEST)
subprocess.run([sys.executable, str(AVB), "erase_footer", "--image", str(DEST)], check=True)
with DEST.open("r+b") as image:
    for logical in range((len(old_rc) + 4095) // 4096):
        physical = int(debugfs(f"bmap {path} {logical}").decode().strip())
        old = old_rc[logical * 4096:(logical + 1) * 4096]
        new = new_rc[logical * 4096:(logical + 1) * 4096]
        image.seek(physical * 4096)
        assert image.read(len(old)) == old
        image.seek(physical * 4096)
        image.write(new)
for command in [
    "write /mnt/d/Android18-GSI/port-air1/netbpfload-air1 /system/bin/netbpfload-air1",
    "set_inode_field /system/bin/netbpfload-air1 mode 0100755",
    "set_inode_field /system/bin/netbpfload-air1 uid 0",
    "set_inode_field /system/bin/netbpfload-air1 gid 0",
    "ea_set -f /mnt/d/Android18-GSI/port-air1/bpfloader-selabel.bin /system/bin/netbpfload-air1 security.selinux",
]:
    debugfs(command, WSL_DEST, True)
assert debugfs("cat /system/bin/netbpfload-air1", WSL_DEST) == binary
assert debugfs("cat " + path, WSL_DEST) == new_rc
print("Rebuilding hashtree", flush=True)
subprocess.run([sys.executable, str(AVB), "add_hashtree_footer", "--image", str(DEST),
                "--partition_name", "system", "--partition_size", str(SOURCE.stat().st_size),
                "--hash_algorithm", "sha256", "--do_not_generate_fec", "--algorithm", "NONE",
                "--salt", "1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d",
                "--prop", "com.android.build.system.os_version:17",
                "--prop", "com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys",
                "--prop", "com.android.build.system.security_patch:2026-11-05"], check=True)
report = {"image": DEST.name, "bytes": DEST.stat().st_size,
          "sha256": hashlib.file_digest(DEST.open("rb"), "sha256").hexdigest(),
          "loader_patches": patches, "bpf_profile_restored": "38.0",
          "loader_before_sha256": hashlib.sha256(original).hexdigest(),
          "loader_after_sha256": hashlib.sha256(binary).hexdigest(),
          "status": "EXPERIMENTAL - NOT BOOT TESTED",
          "limits": ["No BPF program or kernel-feature validation bypassed.",
                     "APEX on-disk contents and signature unchanged; init bind-mounts the test executable.",
                     "SELinux remains enforcing; bind mount needs runtime validation."]}
(BASE / "dsu-loader-candidate.json").write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2), flush=True)

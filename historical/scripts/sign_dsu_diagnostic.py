"""Give the diagnostic image a valid development AVB envelope, preserving its filesystem."""
import hashlib
import json
import pathlib
import shutil
import subprocess

BASE = pathlib.Path(__file__).resolve().parent
SOURCE = BASE / "system-air1-earlyadb-debug.img"
DEST = BASE / "system-air1-signed-debug.img"
KEY = BASE / "keys/air1-avb-development.pem"
WSL_BASE = "/mnt/d/Android18-GSI/port-air1/"
AVB = "/mnt/d/Android18-GSI/references/avbtool.py"
FS_BYTES = 2071744512


def wsl(args):
    result = subprocess.run(["wsl", "-d", "Ubuntu-24.04", "--"] + args,
                            capture_output=True, check=True)
    return result.stdout


KEY.parent.mkdir(exist_ok=True)
if not KEY.exists():
    help_text = subprocess.run(["wsl", "-d", "Ubuntu-24.04", "--", "openssl", "genpkey", "-help"],
                               capture_output=True).stderr
    assert b"-pkeyopt" in help_text and b"-algorithm" in help_text
    wsl(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096",
         "-out", WSL_BASE + "keys/air1-avb-development.pem"])
if DEST.exists():
    raise SystemExit(f"Refusing to overwrite {DEST}")
print("Copying the verified diagnostic filesystem", flush=True)
with SOURCE.open("rb") as src, DEST.open("wb") as dst:
    shutil.copyfileobj(src, dst, 64 * 1024 * 1024)
wsl(["python3", AVB, "erase_footer", "--image", WSL_BASE + DEST.name])
print("Signing AVB metadata with the local development key", flush=True)
wsl(["python3", AVB, "add_hashtree_footer", "--image", WSL_BASE + DEST.name,
     "--partition_name", "system", "--partition_size", "2105049088",
     "--hash_algorithm", "sha256", "--do_not_generate_fec", "--algorithm", "SHA256_RSA4096",
     "--key", WSL_BASE + "keys/air1-avb-development.pem", "--rollback_index", "1793836800",
     "--salt", "1561a87720bac11d5d5ca3e82a3b0ee43a133b330b044f089e4ade507e682a5d",
     "--prop", "com.android.build.system.os_version:17",
     "--prop", "com.android.build.system.fingerprint:Android/generic_system/generic:DEV/DP21.261120.006/17058340:user/release-keys",
     "--prop", "com.android.build.system.security_patch:2026-11-05"])


def filesystem_hash(path):
    digest = hashlib.sha256()
    remaining = FS_BYTES
    with path.open("rb") as stream:
        while remaining:
            data = stream.read(min(remaining, 8 * 1024 * 1024))
            assert data
            digest.update(data)
            remaining -= len(data)
    return digest.hexdigest()


before = filesystem_hash(SOURCE)
after = filesystem_hash(DEST)
assert before == after
report = {"image": DEST.name, "bytes": DEST.stat().st_size,
          "sha256": hashlib.file_digest(DEST.open("rb"), "sha256").hexdigest(),
          "algorithm": "SHA256_RSA4096", "rollback_index": 1793836800,
          "filesystem_bytes": FS_BYTES, "filesystem_unchanged_sha256": after,
          "note": "Local development signature only; not a Google production signature. No bootloader keys changed.",
          "status": "DIAGNOSTIC - NOT BOOT TESTED"}
(BASE / "dsu-signed-candidate.json").write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2), flush=True)

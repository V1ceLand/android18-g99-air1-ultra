"""Passive, bounded ADB observation of a single DSU boot attempt."""
import json
import pathlib
import re
import subprocess
import sys
import time

BASE = pathlib.Path(__file__).resolve().parent.parent / "diagnostics"
BASE.mkdir(exist_ok=True)
PREFIX = sys.argv[1] if len(sys.argv) > 1 else "dsu-compat"
assert re.fullmatch(r"[a-z0-9-]+", PREFIX)
start = time.monotonic()
last = None
disconnected = False
fallback_since = None
sequence = []
log_process = None
log_stream = None
props = ["ro.system.build.fingerprint", "ro.build.version.release",
         "ro.build.version.sdk", "ro.build.version.preview_sdk",
         "ro.build.version.codename", "sys.boot_completed", "init.svc.bootanim",
         "init.svc.zygote", "init.svc.netd", "ro.debuggable", "sys.boot.reason"]


def run(args, timeout=12):
    return subprocess.run(["adb"] + args, capture_output=True, timeout=timeout)


while time.monotonic() - start < 600:
    try:
        devices = run(["devices"]).stdout.decode(errors="replace")
        if "DEVICE_SERIAL\tdevice" not in devices:
            state = {"adb": "unavailable", "devices": devices.strip()}
            disconnected = True
        else:
            result = run(["shell", "; ".join("getprop " + key for key in props)])
            values = result.stdout.decode(errors="replace").replace("\r", "").splitlines()
            state = {"adb": "connected", **dict(zip(props, values))}
            is_target = state.get("ro.build.version.preview_sdk") == "3801"
            if is_target:
                if log_process is None:
                    log_stream = (BASE / f"{PREFIX}-all.log").open("wb")
                    log_process = subprocess.Popen(["adb", "logcat", "-b", "all", "-v", "threadtime"],
                                                   stdout=log_stream, stderr=subprocess.STDOUT)
                for buffer in ["crash", "kernel"]:
                    log = run(["logcat", "-d", "-b", buffer], timeout=15)
                    (BASE / f"{PREFIX}-{buffer}.log").write_bytes(log.stdout)
                if state.get("sys.boot_completed") == "1":
                    shot = run(["exec-out", "screencap", "-p"], timeout=20)
                    if shot.stdout.startswith(b"\x89PNG"):
                        (BASE / f"{PREFIX}-booted.png").write_bytes(shot.stdout)
                    print("TARGET_BOOT_COMPLETED " + json.dumps(state), flush=True)
                    sequence.append(state)
                    break
            elif disconnected and state.get("sys.boot_completed") == "1":
                fallback_since = fallback_since or time.monotonic()
                if time.monotonic() - fallback_since > 15:
                    print("RETURNED_TO_MAIN_SYSTEM " + json.dumps(state), flush=True)
                    sequence.append(state)
                    break
        if state != last:
            sequence.append(state)
            print(json.dumps(state), flush=True)
            last = state
    except subprocess.TimeoutExpired:
        print("ADB probe timeout", flush=True)
    time.sleep(3)
if log_process is not None:
    if log_process.poll() is None:
        log_process.terminate()
        log_process.wait(timeout=10)
    log_stream.close()
(BASE / f"{PREFIX}-boot-sequence.json").write_text(json.dumps(sequence, indent=2))

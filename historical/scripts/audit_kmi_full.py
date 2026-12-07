"""Read-only CRC/provider audit of the actual Air1 Ultra module set."""
import collections
import hashlib
import json
import pathlib
import subprocess

BASE = pathlib.Path(__file__).resolve().parent


def symbols(path, option):
    result = subprocess.run(["modprobe", option, str(path)], text=True, capture_output=True)
    if result.returncode:
        if option == "--show-exports" and "No data available" in result.stderr:
            sections = subprocess.run(["llvm-readelf", "-S", str(path)],
                                      text=True, capture_output=True, check=True).stdout
            if "__ksymtab" not in sections:
                return {}
        raise RuntimeError(f"{path}: {result.stderr}")
    return {parts[1]: int(parts[0], 16) for line in result.stdout.splitlines()
            if len(parts := line.split()) == 2 and parts[0].startswith("0x")}


targets = {}
for version, directory in [("5.10.269", "gki-5.10.269"), ("6.18.32", "gki-prebuilt")]:
    targets[version] = {parts[1]: int(parts[0], 16)
                        for line in (BASE / directory / "vmlinux.symvers").read_text().splitlines()
                        if len(parts := line.split()) >= 2 and parts[0].startswith("0x")}

modules = {}
for directory in ["stock-ramdisk-modules", "stock-vendor-dlkm"]:
    for path in sorted((BASE / directory).rglob("*.ko")):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if path.name in modules:
            if digest != modules[path.name]["sha256"]:
                raise RuntimeError(f"Conflicting copies of {path.name}")
            continue
        modules[path.name] = {"path": str(path.relative_to(BASE)), "sha256": digest,
                              "imports": symbols(path, "--dump-modversions"),
                              "exports": symbols(path, "--show-exports")}

providers = collections.defaultdict(list)
for name, data in modules.items():
    for symbol, crc in data["exports"].items():
        providers[symbol].append((name, crc))

summary = {"modules": len(modules), "targets": {}}
details = {}
for version, core in targets.items():
    missing, mismatches = [], []
    core_symbols, module_symbols = set(), set()
    for name, data in modules.items():
        for symbol, crc in data["imports"].items():
            if symbol in core:
                core_symbols.add(symbol)
                if crc != core[symbol]:
                    mismatches.append({"module": name, "symbol": symbol,
                                       "expected": hex(crc), "actual": hex(core[symbol])})
            elif symbol in providers:
                module_symbols.add(symbol)
                if not any(provider_crc == crc for _, provider_crc in providers[symbol]):
                    mismatches.append({"module": name, "symbol": symbol,
                                       "expected": hex(crc), "providers": providers[symbol]})
            else:
                missing.append({"module": name, "symbol": symbol, "crc": hex(crc)})
    summary["targets"][version] = {
        "core_symbols": len(core_symbols), "module_symbols": len(module_symbols),
        "crc_mismatches": len(mismatches), "missing_imports": len(missing),
        "modules_with_mismatch": len({entry["module"] for entry in mismatches})}
    details[version] = {"mismatches": mismatches, "missing": missing}

output = {"summary": summary, "details": details, "modules": modules,
          "limits": ["Static CRC/provider check only; not a runtime boot test.",
                     "Firmware, module signatures, vermagic and device tree need separate checks."]}
(BASE / "kernel-kmi-full-audit.json").write_text(json.dumps(output, indent=2))
print(json.dumps(summary, indent=2))

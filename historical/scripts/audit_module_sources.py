import pathlib,re,json,tarfile,subprocess
p=pathlib.Path("port-air1")
norm=lambda s:s.strip().removesuffix(".ko").replace("-","_")
base=p/"mindone-kernel/mindone"
build=(base/"modules/BUILD.bazel").read_text()
ddk={norm(x):x for x in re.findall(r'out\s*=\s*"([^"]+\.ko)"',build)}
tree={norm(x):x for x in re.findall(r'"([^"]+\.ko)"',(base/"BUILD.bazel").read_text())}
with tarfile.open(p/"gki-prebuilt/system_dlkm_staging_archive.tar.gz") as t:
 gki={norm(pathlib.PurePosixPath(n).name):pathlib.PurePosixPath(n).name for n in t.getnames() if n.endswith(".ko")}
a={norm(x):x.strip() for x in (p/"ramdisk-lib_modules_modules.load").read_text().splitlines() if x.strip()}
v={norm(x):x.strip() for x in (p/"vendor-dlkm-inventory.txt").read_text(encoding="utf-8-sig").splitlines() if x.strip().endswith(".ko")}
live={norm(x.split()[0]) for x in (p/"live-modules.txt").read_text(encoding="utf-8-sig").splitlines() if x.strip() and len(x.split())>3}
rows=[]
for n in sorted(set(a)|set(v)):
 candidates=[(kind,d[n]) for kind,d in [("GKI module",gki),("DDK source",ddk),("ACK in-tree source",tree)] if n in d]
 rows.append({"module":n,"early_load":n in a,"vendor_dlkm":n in v,"loaded_now":n in live,"candidate_sources":candidates,"status":"name match only" if candidates else "needs mapping or source"})
(p/"module-source-audit.json").write_text(json.dumps(rows,indent=2),encoding="utf-8")
import csv
with (p/"module-source-audit.csv").open("w",newline="",encoding="utf-8-sig") as f:
 w=csv.writer(f);w.writerow(["Module","Early boot","Vendor DLKM","Loaded now","Candidate source","Status"])
 for r in rows:w.writerow([r["module"],r["early_load"],r["vendor_dlkm"],r["loaded_now"],"; ".join(k+":"+x for k,x in r["candidate_sources"]),r["status"]])
for group in [rows,[r for r in rows if r["early_load"]],[r for r in rows if r["loaded_now"]]]:
 print("total",len(group),"name candidates",sum(bool(r["candidate_sources"]) for r in group),"unmapped",sum(not r["candidate_sources"] for r in group))
print("early boot unmatched:",", ".join(r["module"] for r in rows if r["early_load"] and not r["candidate_sources"]))


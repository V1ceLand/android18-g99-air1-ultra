import pathlib,subprocess,json
p=pathlib.Path("/mnt/d/Android18-GSI/port-air1")
def sym(f):
 return {a[1]:int(a[0],16) for l in f.read_text().splitlines() if len(a:=l.split())>=2 and a[0].startswith("0x")}
targets={ver:sym(p/d/"vmlinux.symvers") for ver,d in [("5.10.269","gki-5.10.269"),("6.18.32","gki-prebuilt")]}
rows=[]; imports={}
for f in sorted((p/"stock-ramdisk-modules").glob("*.ko")):
 proc=subprocess.run(["modprobe","--dump-modversions",str(f)],capture_output=True,text=True)
 if proc.returncode: print("error",f.name,proc.stderr);continue
 m={a[1]:int(a[0],16) for l in proc.stdout.splitlines() if len(a:=l.split())==2 and a[0].startswith("0x")}
 imports.update(m)
 row={"module":f.name,"imports":len(m)}
 for ver,t in targets.items():
  common=m.keys()&t.keys(); dif=[k for k in sorted(common) if m[k]!=t[k]]
  row[ver]={"matched":len(common)-len(dif),"mismatch":dif,"not_in_core":len(m.keys()-t.keys())}
 rows.append(row)
(p/"kernel-kmi-audit.json").write_text(json.dumps(rows,indent=2))
for ver,t in targets.items():
 c=imports.keys()&t.keys(); bad=sorted(k for k in c if imports[k]!=t[k])
 print(ver,"modules",len(rows),"unique imports",len(imports),"common core",len(c),"CRC mismatch",len(bad),"absent from core",len(imports.keys()-t.keys()),"mismatch examples",bad[:15])
 print("modules with any CRC mismatch",sum(bool(r[ver]["mismatch"]) for r in rows))

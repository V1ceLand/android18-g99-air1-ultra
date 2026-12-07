import pathlib,struct,hashlib,lz4.block,json
p=pathlib.Path("port-air1")
b=(p/"vendor-ramdisk.lz4").read_bytes()
assert b[:4]==bytes.fromhex("02214c18")
pos=4; chunks=[]
while pos+4<=len(b):
 n=struct.unpack_from("<I",b,pos)[0];pos+=4
 if n==0:break
 assert 0<n<=len(b)-pos,(pos,n)
 chunks.append(lz4.block.decompress(b[pos:pos+n],uncompressed_size=8*1024*1024));pos+=n
data=b"".join(chunks);(p/"vendor-ramdisk.cpio").write_bytes(data)
assert data.startswith(b"070701")
entries=[]; pos=0
while pos+110<=len(data):
 if data[pos:pos+6] not in (b"070701",b"070702"):break
 h=[int(data[pos+6+8*i:pos+14+8*i],16) for i in range(13)]
 size,ns=h[6],h[11]
 name=data[pos+110:pos+110+ns-1].decode("utf-8","replace")
 pos=(pos+110+ns+3)&~3
 body=data[pos:pos+size];pos=(pos+size+3)&~3
 if name=="TRAILER!!!":break
 entries.append(dict(name=name,size=size,mode=oct(h[1])))
 if name.split("/")[-1] in ("modules.load","modules.load.recovery","modules.dep","modules.alias","modules.softdep","modules.blocklist"):
  (p/("ramdisk-"+name.replace("/","_"))).write_bytes(body)
  if name.endswith("modules.load"): print(name,len(body),len(body.splitlines()))
 if name.endswith(".ko"): 
  # extract only module binaries to isolated directory, no execution
  dest=p/"stock-ramdisk-modules"/pathlib.PurePosixPath(name).name
  dest.parent.mkdir(exist_ok=True)
  dest.write_bytes(body)
(p/"ramdisk-inventory.json").write_text(json.dumps(entries,indent=2),encoding="utf-8")
print("cpio bytes",len(data),"entries",len(entries),"modules",sum(x["name"].endswith(".ko") for x in entries))
# Walk FDT structure without external executable.
d=(p/"stock.dtb").read_bytes();_,total,so,st,_,_,_,_,ss,sz=struct.unpack_from(">10I",d)
pos=so; stack=[]; nodes=[]; align=lambda x:(x+3)&~3
while pos<so+sz:
 tag=struct.unpack_from(">I",d,pos)[0];pos+=4
 if tag==1:
  e=d.index(0,pos); stack.append(d[pos:e].decode("ascii","replace"));pos=align(e+1)
  nodes.append({"path":"/".join(stack) or "/", "properties":{}})
 elif tag==2:stack.pop()
 elif tag==3:
  n,off=struct.unpack_from(">II",d,pos);pos+=8;e=d.index(0,st+off);name=d[st+off:e].decode();val=d[pos:pos+n];pos=align(pos+n)
  node=next(x for x in reversed(nodes) if x["path"]==("/".join(stack) or "/"))
  if name in ("compatible","model","status","device_type"):node["properties"][name]=val.rstrip(b"\0").decode("utf-8","replace").split("\0")
  else:node["properties"][name]=val.hex()
 elif tag==4:continue
 elif tag==9:break
 else:raise ValueError((tag,pos))
(p/"stock-dtb-inventory.json").write_text(json.dumps(nodes,indent=2),encoding="utf-8")
print("FDT nodes",len(nodes),"root",nodes[0]["properties"].get("compatible"),nodes[0]["properties"].get("model"))


import io, urllib.request, zipfile, pathlib, hashlib, re
URL="https://drive.usercontent.google.com/download?id=1AJUk2mtzxG-7Euxe5GFD8P0gOVEPBcan&export=download&confirm=t"
SIZE=3097228980
class RemoteZip(io.RawIOBase):
 def __init__(self): self.pos=0
 def readable(self): return True
 def seekable(self): return True
 def tell(self): return self.pos
 def seek(self,offset,whence=0):
  self.pos=offset if whence==0 else self.pos+offset if whence==1 else SIZE+offset
  return self.pos
 def read(self,n=-1):
  n=SIZE-self.pos if n<0 else min(n,SIZE-self.pos)
  if n<=0: return b""
  start=self.pos; end=start+n-1
  with urllib.request.urlopen(urllib.request.Request(URL,headers={"Range":f"bytes={start}-{end}","User-Agent":"Mozilla/5.0"}),timeout=30) as r:
   assert r.status==206 and r.headers["Content-Range"]==f"bytes {start}-{end}/{SIZE}",(r.status,r.headers.get("Content-Range"))
   data=r.read(n+1)
  assert len(data)==n,(len(data),n)
  self.pos+=n
  return data
out=pathlib.Path("references/stock-YO-T3048"); out.mkdir(parents=True,exist_ok=True)
with zipfile.ZipFile(RemoteZip()) as z:
 (out/"archive-index.txt").write_text("\n".join(f"{i.file_size:12} {i.filename}" for i in z.infolist()),encoding="utf-8")
 for i in z.infolist():
  name=pathlib.PurePosixPath(i.filename).name
  if i.is_dir() or i.file_size>150*1024*1024: continue
  if not re.search(r"(^boot(?:-debug|_[ab])?\.img$|^vendor_boot(?:_[ab])?\.img$|^dtbo(?:_[ab])?\.img$|^vbmeta.*\.img$|scatter|download_agent|\.auth$|^da.*\.bin$|release_note\.txt|flash\.xml|preloader.*\.bin$)",name,re.I): continue
  dest=out.joinpath(*pathlib.PurePosixPath(i.filename).parts)
  assert dest.resolve().is_relative_to(out.resolve())
  dest.parent.mkdir(parents=True,exist_ok=True)
  print("EXTRACT",i.filename,i.file_size,flush=True)
  # read compressed member in a single request to avoid thousands of range requests
  z.fp.seek(i.header_offset)
  import struct,zlib
  h=z.fp.read(30)
  nl,xl=struct.unpack_from("<HH",h,26)
  z.fp.seek(i.header_offset+30+nl+xl)
  c=z.fp.read(i.compress_size)
  d=c if i.compress_type==0 else zlib.decompress(c,-15) if i.compress_type==8 else None
  assert d is not None and len(d)==i.file_size and (zlib.crc32(d)&0xffffffff)==i.CRC
  dest.write_bytes(d)
  print("OK",hashlib.sha256(d).hexdigest(),flush=True)
print("DONE",flush=True)


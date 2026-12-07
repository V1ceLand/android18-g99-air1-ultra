"""Read and validate the captured liblp metadata; does not change the phone."""
import hashlib
import json
import pathlib
import struct

B=pathlib.Path(__file__).resolve().parent
raw=(B.parent/'diagnostics/root-dsu-lp-metadata.bin').read_bytes()
geometry=bytearray(raw[:struct.unpack_from('<I',raw,4)[0]])
expected=geometry[8:40]
geometry[8:40]=b'\0'*32
assert hashlib.sha256(geometry).digest()==expected
assert struct.unpack_from('<I',raw,0)[0]==0x616c4467
h=bytearray(raw[4096:4096+struct.unpack_from('<I',raw,4104)[0]])
assert struct.unpack_from('<I',h)[0]==0x414c5030
expected=h[12:44]
h[12:44]=b'\0'*32
assert hashlib.sha256(h).digest()==expected
tables=raw[4096+len(h):]
assert len(tables)==struct.unpack_from('<I',h,44)[0]
assert hashlib.sha256(tables).digest()==h[48:80]
def rows(which,fmt):
    off,n,size=struct.unpack_from('<III',h,80+which*12)
    assert size==struct.calcsize(fmt)
    return [struct.unpack_from(fmt,tables,off+i*size) for i in range(n)]
parts=rows(0,'<36sIIII')
extents=rows(1,'<QIQI')
devices=rows(3,'<QIIQ36sI')
ds=[{'name':d[4].split(b'\0')[0].decode(),'size':d[3],'first_logical_sector':d[0]} for d in devices]
ps=[]
for name,attrs,first,count,group in parts:
    name=name.split(b'\0')[0].decode()
    entries=[]
    sector=0
    for length,kind,data,source in extents[first:first+count]:
        assert kind==0 and source<len(ds)
        assert data>=ds[source]['first_logical_sector']
        assert (data+length)*512<=ds[source]['size']
        entries.append({'sector':sector,'length':length,'source':source,'physical_sector':data})
        sector+=length
    ps.append({'name':name,'bytes':sector*512,'extents':entries})
report={'devices':ds,'partitions':ps,'metadata_sha256':hashlib.sha256(raw).hexdigest()}
(B.parent/'diagnostics/root-dsu-extents.json').write_text(json.dumps(report,indent=2))
print(json.dumps({'devices':ds,'partitions':[{'name':p['name'],'bytes':p['bytes'],'extent_count':len(p['extents'])} for p in ps]},indent=2))

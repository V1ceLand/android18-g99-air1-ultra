"""Gate attach AND query of the 5.15+ sockops feature on the actual kernel version."""
import capstone
import pathlib
import struct
from library_delta_builder import build

B=pathlib.Path(__file__).resolve().parent
source=(B/'libnetd_air1-soname.so').read_bytes()
binary=bytearray(source)
ph=struct.unpack_from('<Q',source,32)[0]
ps,n=struct.unpack_from('<HH',source,54)
segs=[struct.unpack_from('<IIQQQQQQ',source,ph+i*ps) for i in range(n)]
def off(va):
    s=next(s for s in segs if s[0]==1 and s[3]<=va<s[3]+s[5])
    return s[2]+va-s[3]
md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
assert source== (B/'libnetd_air1-soname.so').read_bytes()
ldr=struct.unpack_from('<I',source,off(0xc138))[0]
assert next(md.disasm(struct.pack('<I',ldr),0)).op_str=='w8, [x22, #0x10]'
patches=[]
for start,execute,skip in [(0xc128,0xc150,0xc180),(0xc414,0xc43c,0xc460)]:
    original=list(md.disasm(source[off(start):off(start)+40],start))
    assert original[0].mnemonic=='ldrb' and original[1].mnemonic=='tbnz'
    code=[ldr,0x53107d09,0x7100001f|(0x50f<<10)|(9<<5),
          0x54000003|((((skip-(start+12))//4)&0x7ffff)<<5),
          0x14000000|(((execute-(start+16))//4)&0x3ffffff)]+[0xd503201f]*5
    encoded=struct.pack('<10I',*code)
    decoded=list(md.disasm(encoded,start))
    assert [(x.mnemonic,x.op_str) for x in decoded[:3]]==[
        ('ldr','w8, [x22, #0x10]'),('lsr','w9, w8, #0x10'),('cmp','w9, #0x50f')]
    assert decoded[3].mnemonic=='b.lo' and decoded[3].op_str.lstrip('#')==hex(skip)
    assert decoded[4].mnemonic=='b' and decoded[4].op_str.lstrip('#')==hex(execute)
    binary[off(start):off(start)+40]=encoded
    patches.append({'va':hex(start),'behavior':'Attach/query sockops only if actual kernel major.minor >=5.15'})
allowed={off(s)+i for s in [0xc128,0xc414] for i in range(40)}
assert all(i in allowed for i,(a,b) in enumerate(zip(source,binary)) if a!=b)
(B/'libnetd_air1-sockopsgate.so').write_bytes(binary)
build('netd-sockopsgate','dsu-netd510-soname-candidate.json',binary,
      {'patches':patches,'note':'Android 18 has isAtLeast26Q4=true. The unsupported sockops attachment and matching query are gated on real kernel>=5.15. All other BPF attachments, queries and loopback tests remain.'})

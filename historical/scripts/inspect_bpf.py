import pathlib,struct,capstone
b=pathlib.Path("inspect/apex/bin/netbpfload").read_bytes()
off=struct.unpack_from("<Q",b,32)[0]; es,n=struct.unpack_from("<HH",b,54)
segs=[struct.unpack_from("<IIQQQQQQ",b,off+i*es) for i in range(n)]
def va(o):
 for t,f,p,v,pa,fs,ms,a in segs:
  if t==1 and p<=o<p+fs:return v+o-p
targets={va(b.index(x)):x.decode() for x in [b"Android 27Q2 requires kernel 6.1.",b"Android 26Q3 requires kernel 5.15."]}
md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM); md.detail=True
for t,f,p,v,pa,fs,ms,a in segs:
 if t!=1 or not f&1:continue
 ins=list(md.disasm(b[p:p+fs],v))
 for i,x in enumerate(ins):
  if x.mnemonic!="adrp":continue
  reg=x.operands[0].reg; page=x.operands[1].imm
  for j in range(i+1,min(i+8,len(ins))):
   y=ins[j]
   if y.mnemonic=="add" and len(y.operands)==3 and y.operands[1].type==1 and y.operands[1].reg==reg and y.operands[2].type==2:
    target=page+y.operands[2].imm
    if target in targets:
     print("\n"+targets[target],hex(x.address))
     for z in ins[max(0,i-24):i+25]: print(hex(z.address),z.mnemonic,z.op_str)


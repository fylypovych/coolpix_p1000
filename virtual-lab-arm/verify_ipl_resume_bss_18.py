"""Bounded original P1000 v1.8 IPL boot choice and BSS-fill setup audit.
Hardware status is simulated; no DMA or physical I/O."""
import struct,hashlib
from verify_timer import HERE
from unicorn import *
from unicorn.arm_const import *
d=(HERE.parent/'P1000-1.8-decoded-analysis.bin').read_bytes()
assert hashlib.sha256(d).hexdigest()=='20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835'
off=d.index(b'IPL LENGTH=')+0x100;ipl=d[off:off+0x20000];base=0x10000000
assert hashlib.sha256(ipl).hexdigest()=='d5c29d9dadf42f580f86f72c6668e3cb021f8657c9d9dd0e0ea12384a20f2818'
def fixture():
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 u.mem_map(base,len(ipl),UC_PROT_ALL);u.mem_write(base,ipl);u.mem_protect(base,len(ipl),UC_PROT_READ|UC_PROT_EXEC)
 u.mem_map(0x71000000,4096,UC_PROT_READ|UC_PROT_WRITE);u.reg_write(UC_ARM_REG_SP,0x71000800)
 return u
for status in [0,1,0x80000000,0x80000001]:
 u=fixture();u.mem_map(0x22000000,4096,UC_PROT_ALL);u.mem_write(0x22000280,struct.pack('<I',status));u.mem_protect(0x22000000,4096,UC_PROT_READ)
 pcs=[];writes=[];reads=[]
 def hk(u,pc,size,_):
  pcs.append(pc)
  if pc in [base+0x1a3c,base+0x1a64]:u.emu_stop();return
  assert base+0x1a30<=pc<base+0x1a3c or base+0x2d00<=pc<=base+0x2d14
 def wr(u,a,ad,size,v,_):
  assert 0x71000000<=ad and ad+size<=0x71001000;writes.append(ad)
 def rd(u,a,ad,size,v,_):
  assert base<=ad<base+len(ipl) or 0x71000000<=ad<0x71001000 or (ad==0x22000280 and size==4)
  if ad==0x22000280:reads.append(ad)
 u.hook_add(UC_HOOK_CODE,hk);u.hook_add(UC_HOOK_MEM_WRITE,wr);u.hook_add(UC_HOOK_MEM_READ,rd)
 u.emu_start(base+0x1a30,base+0x1a68,count=40,timeout=500000)
 p=u.reg_read(UC_ARM_REG_PC)
 print(hex(status),'steps',len(pcs),'branch',hex(p),'reads',len(reads),'stack writes',len(writes))
 assert p==base+(0x1a3c if status&1 else 0x1a64) and len(reads)==1
# Stock FIRM SECINFO BSS descriptor, mapped read-only; no DMA invoked.
u=fixture();desc=0xc1398
assert struct.unpack_from('<6I',d,desc-0xbff00)==(0xc13b8,0xc13b0,0xc1c00000,0x16cccc,0xc,0)
u.mem_map(0xc1000,0x1000,UC_PROT_ALL);u.mem_write(0xc1000,d[0xc1000-0xbff00:0xc2000-0xbff00]);u.mem_protect(0xc1000,0x1000,UC_PROT_READ)
u.reg_write(UC_ARM_REG_R0,desc);u.reg_write(UC_ARM_REG_LR,0x73000000)
pcs=[];writes=[]
def hk(u,pc,size,_):pcs.append(pc)
def wr(u,a,ad,size,v,_):
 assert 0x71000000<=ad and ad+size<=0x71001000;writes.append(ad)
u.hook_add(UC_HOOK_CODE,hk);u.hook_add(UC_HOOK_MEM_WRITE,wr)
u.emu_start(base+0x5210,base+0x7464,count=300,timeout=500000)
assert u.reg_read(UC_ARM_REG_PC)==base+0x7464
result=struct.unpack('<5I',u.mem_read(u.reg_read(UC_ARM_REG_R0),20))
print('steps',len(pcs),'pc',hex(u.reg_read(UC_ARM_REG_PC)),'stack writes',len(writes),'args',tuple(hex(x) for x in result))
assert result==(0xc1c00000,0x16cccc,0,0,0)
print('5/5 PASS: branches and exact stock BSS fill arguments only, no DMA, physical power cycle or hardware operation')

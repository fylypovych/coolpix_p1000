"""Bounded stock P1000 v1.8 discovery-metadata and PTP-mode-reset audit.
No device access; no physical request or firmware modification."""
from verify_timer import decompress_lzss,HERE
import struct,hashlib
from unicorn import *
from unicorn.arm_const import *
d=(HERE.parent/'P1000-1.8-decoded-analysis.bin').read_bytes()
assert hashlib.sha256(d).hexdigest()=='20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835'
r=decompress_lzss(d[0xc2a900:0xc2a900+struct.unpack_from('<I',d,0x1368)[0]],struct.unpack_from('<I',d,0x1460)[0])
for name in [b'HDISCVRY.SXC',b'NEUTRAL.TXT']:
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 def code(base,blob):
  p=base&~4095;n=(base-p+len(blob)+4095)&~4095;u.mem_map(p,n,UC_PROT_ALL);u.mem_write(base,blob);u.mem_protect(p,n,UC_PROT_READ|UC_PROT_EXEC)
 code(0xbff00,d);code(0xc0f67000,r)
 for p in (0x71000000,0x72000000,0xc1cc1000,0xc1c8c000):u.mem_map(p,0x1000,UC_PROT_READ|UC_PROT_WRITE)
 u.mem_write(0x72000000,name+b'\x00');u.mem_write(0x72000100,b'\xa5'*4)
 for reg,v in [(UC_ARM_REG_R0,0x72000000),(UC_ARM_REG_R1,0x72000100),(UC_ARM_REG_SP,0x71000800),(UC_ARM_REG_LR,0x73000000)]:u.reg_write(reg,v)
 u.mem_map(0x73000000,4096,UC_PROT_EXEC)
 pcs=[];writes=[]
 def hk(u,pc,size,_):pcs.append(pc)
 def wr(u,a,ad,size,v,_):
  writes.append((hex(ad),size,hex(v),hex(u.reg_read(UC_ARM_REG_PC))))
  if not (0x71000000<=ad and ad+size<=0x71001000 or (ad in (0x72000100,0xc1cc1024,0xc1c8c938) and size==4)):raise RuntimeError('unexpected write')
 u.hook_add(UC_HOOK_CODE,hk);u.hook_add(UC_HOOK_MEM_WRITE,wr)
 def val(a):return struct.unpack('<I',u.mem_read(a,4))[0]
 u.emu_start(0x2f9728,0x73000000,count=3000,timeout=500000)
 print(name,'steps',len(pcs),'r0',hex(u.reg_read(UC_ARM_REG_R0)),'meta/mode/flag',*[hex(val(a)) for a in (0x72000100,0xc1c8c938,0xc1cc1024)])
 assert u.reg_read(UC_ARM_REG_PC)==0x73000000
 if name==b'HDISCVRY.SXC':
  assert (u.reg_read(UC_ARM_REG_R0),val(0xc1c8c938),val(0xc1cc1024))==(0,3,1)
  pcs.clear();writes.clear();u.reg_write(UC_ARM_REG_LR,0x73000000)
  u.emu_start(0x2f965c,0x73000000,count=100,timeout=500000)
  print('mode reset steps',len(pcs),'mode/flag',*[hex(val(a)) for a in (0xc1c8c938,0xc1cc1024)],'writes',writes)
  assert u.reg_read(UC_ARM_REG_PC)==0x73000000
  assert val(0xc1c8c938)==0xffffeeee and val(0xc1cc1024)==1
 else:
  assert (u.reg_read(UC_ARM_REG_R0),val(0x72000100),val(0xc1c8c938),val(0xc1cc1024))==(0xffffffff,0xa5a5a5a5,0,0)
print('3/3 PASS: original instructions, synthetic RAM metadata only; reset is NOT full cleanup')

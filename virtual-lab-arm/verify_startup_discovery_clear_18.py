"""Bounded original P1000 v1.8 startup RAM zero-fill audit.
No physical camera access or modified firmware."""
import struct,hashlib
from verify_timer import HERE
from unicorn import *
from unicorn.arm_const import *
d=(HERE.parent/'P1000-1.8-decoded-analysis.bin').read_bytes()
assert hashlib.sha256(d).hexdigest()=='20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835'
START,END=struct.unpack_from('<II',d,0xc1958-0xbff00)
FLAG=0xc1cc1024; MODE=0xc1c8c938
for first in [0xA5A5A5A5,0]:
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 u.mem_map(0xc1000,0x1000,UC_PROT_ALL);u.mem_write(0xc1000,d[0xc1000-0xbff00:0xc2000-0xbff00]);u.mem_protect(0xc1000,0x1000,UC_PROT_READ|UC_PROT_EXEC)
 u.mem_map(START,(END-START+4095)&~4095,UC_PROT_READ|UC_PROT_WRITE)
 u.mem_map(0x71000000,4096,UC_PROT_READ|UC_PROT_WRITE);u.reg_write(UC_ARM_REG_SP,0x71000800)
 u.mem_write(START,struct.pack('<I',first));u.mem_write(FLAG,struct.pack('<I',1));u.mem_write(MODE,struct.pack('<I',3))
 count=0;writes=0;lo=END;hi=START
 def hk(u,pc,size,_):
  global count
  count+=1
  if pc==0xc1884:u.emu_stop()
  elif not (0xc184c<=pc<0xc1884 or 0xc18a0<=pc<=0xc1930):raise RuntimeError('unexpected code '+hex(pc))
 def wr(u,a,ad,size,v,_):
  global writes,lo,hi
  if START<=ad and ad+size<=END:
   assert v==0
   writes+=1;lo=min(lo,ad);hi=max(hi,ad+size)
  elif not (0x71000000<=ad and ad+size<=0x71001000):raise RuntimeError('unexpected write '+hex(ad))
 u.hook_add(UC_HOOK_CODE,hk);u.hook_add(UC_HOOK_MEM_WRITE,wr)
 u.emu_start(0xc184c,0xc1884,count=1000000,timeout=5000000)
 a,b=[struct.unpack('<I',u.mem_read(p,4))[0] for p in (MODE,FLAG)]
 print('first',hex(first),'range',hex(START),hex(END),'steps',count,'writes',writes,'covered',hex(lo),hex(hi),'mode',a,'flag',b,'pc',hex(u.reg_read(UC_ARM_REG_PC)))
 assert u.reg_read(UC_ARM_REG_PC)==0xc1884
 assert (a,b)==((0,0) if first else (3,1))
 if first: assert lo==START and hi==END and writes*4==END-START
print('2/2 PASS conditional startup zero-fill; not full reboot or physical USB lifecycle')

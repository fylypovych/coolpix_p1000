"""Stock 1.8 raw temperature-input forwarding test; no hardware I/O.
Run from project root with Python/unicorn and prepared local decoded 1.8.
No temperature threshold or physical safety response evaluated.
"""
import struct,hashlib
from pathlib import Path
from verify_timer import decompress_lzss
from unicorn import *
from unicorn.arm_const import *
root=Path(__file__).resolve().parents[1]
p=root/'P1000-1.8-decoded-analysis.bin'
b=p.read_bytes(); sha=hashlib.sha256(b).hexdigest(); assert sha=='20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835'
base=0xc0f67000;r=decompress_lzss(b[0xc2a900:0xc2a900+struct.unpack_from('<I',b,0x1368)[0]],struct.unpack_from('<I',b,0x1460)[0]);stack=0x70000000;stop=0x70002000;output=0x70001000;sentinel=0xdeadbeef
common=[(0xc1245354,0xc1245360),(0xc116199c,0xc11619a4),(0xc11753a8,0xc11753b4),(0xc116bb1c,0xc116bb20)]
for which,entry,byte,ranges in [('body',0xc1108174,5,[(0xc1108174,0xc110819c),(0xc116c1dc,0xc116c1f0)]),('battery',0xc11083a0,4,[(0xc11083a0,0xc11083b4),(0xc110cfb0,0xc110cfbc),(0xc11081ac,0xc11081c0),(0xc1108190,0xc110819c)])]:
 for status,sample in [(0,0),(0,128),(0,255),(1,255)]:
  u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN); u.ctl_set_cpu_model(UC_CPU_ARM_926)
  allowed=common+ranges
  for page in {p for x,z in allowed for p in (x&~4095,(z-1)&~4095)}:
   u.mem_map(page,4096);u.mem_write(page,r[page-base:page-base+4096]);u.mem_protect(page,4096,UC_PROT_READ|UC_PROT_EXEC)
  u.mem_map(stack,8192,UC_PROT_READ|UC_PROT_WRITE);u.mem_map(stop,4096,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(output,struct.pack('<I',sentinel));u.reg_write(UC_ARM_REG_R0,output);u.reg_write(UC_ARM_REG_SP,stack+4096-16);u.reg_write(UC_ARM_REG_LR,stop)
  observed={'mock':0,'steps':0,'done':False}
  def code(uc,a,n,_):
   observed['steps']+=1
   if a==stop:observed['done']=True;uc.emu_stop();return
   assert any(x<=a<z for x,z in allowed),(hex(a),which)
   if a==0xc116bb1c:
    observed['mock']+=1
    pos=uc.reg_read(UC_ARM_REG_SP);uc.mem_write(pos+byte,bytes([sample]));uc.reg_write(UC_ARM_REG_R0,status);uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
  def wr(uc,access,a,n,val,_):assert stack<=a<=stack+4096-n or (a==output and n==4),(hex(a),n)
  u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,wr);u.emu_start(entry,stop+4,count=100,timeout=500000)
  got=struct.unpack('<I',u.mem_read(output,4))[0];assert observed['done'] and observed['mock']==1 and got==(sample if status==0 else sentinel), (which,observed,got)
  print('PASS',which,'raw sample',sample,'hardware status',status,'output',got if got!=sentinel else 'unchanged','instructions',observed['steps'])
assert hashlib.sha256(p.read_bytes()).hexdigest()==sha
print('8/8 original-stock raw sensor-input forwarding tests pass; no temperature threshold or physical safety response evaluated.')


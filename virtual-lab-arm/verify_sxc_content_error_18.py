"""Bounded stock SXC negative-content handler and response readback audit.
Synthetic RAM inputs, read-only original code, no physical USB."""
from verify_timer import decompress_lzss,HERE
import struct,hashlib,collections
from unicorn import *
from unicorn.arm_const import *
d=(HERE.parent/'P1000-1.8-decoded-analysis.bin').read_bytes()
assert hashlib.sha256(d).hexdigest()=='20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835'
r=decompress_lzss(d[0xc2a900:0xc2a900+struct.unpack_from('<I',d,0x1368)[0]],struct.unpack_from('<I',d,0x1460)[0])
mirror=decompress_lzss(d[0xa84100:0xa84100+0x1a668a],0x422a34);assert hashlib.sha256(mirror).hexdigest()=='b6b3fd79bbd944dd395d6ade638e6847fbfdb2a2fbeff94abc500bec7bb03645'
for data in [b'',b'not-xml']:
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 def code(base,blob):
  p=base&~4095;n=(base-p+len(blob)+4095)&~4095;u.mem_map(p,n,UC_PROT_ALL);u.mem_write(base,blob);u.mem_protect(p,n,UC_PROT_READ|UC_PROT_EXEC)
 code(0xbff00,d);code(0xc0f67000,r)
 ranges=[(0xc0b44000,0xc0b44000+len(mirror),'mirror'),(0x71000000,0x71010000,'stack'),(0x72000000,0x72010000,'fixture'),(0xc1c00000,0xc1d6cccc,'bss'),(0x4cf11000,0x4cf21000,'scratch')]
 for lo,hi,label in ranges:u.mem_map(lo,(hi-lo+4095)&~4095,UC_PROT_READ|UC_PROT_WRITE)
 u.mem_write(0xc0b44000,mirror)
 u.mem_write(0x72000000,b'HDISCVRY.SXC\x00');u.mem_write(0x72000100,data+b'\x00')
 u.mem_write(0xc1cc1028,struct.pack('<I',0x72001000));u.mem_write(0xc1cc1024,struct.pack('<I',1));u.mem_write(0xc1c8c938,struct.pack('<I',3))
 for reg,v in [(UC_ARM_REG_R0,0x72000000),(UC_ARM_REG_R1,0x72000100),(UC_ARM_REG_R2,len(data)),(UC_ARM_REG_SP,0x7100f000),(UC_ARM_REG_LR,0x73000000)]:u.reg_write(reg,v)
 u.mem_map(0x73000000,4096,UC_PROT_EXEC)
 pcs=[];writes=collections.Counter();marks=[]
 def hk(u,pc,size,_):
  pcs.append(pc)
  if pc in [0xc123e594,0xc123e5bc,0xc123e9dc,0xc123e46c,0xc11f234c,0xc123ea70]:marks.append((hex(pc),hex(u.reg_read(UC_ARM_REG_R0))))
 def wr(u,a,ad,size,v,_):
  for lo,hi,label in ranges:
   if lo<=ad and ad+size<=hi:writes[label]+=1;return
  raise RuntimeError('unexpected write '+hex(ad))
 def rd(u,a,ad,size,v,_):
  assert any(lo<=ad and ad+size<=hi for lo,hi,label in ranges) or (0xbff00<=ad and ad+size<=0xbff00+len(d)) or (0xc0f67000<=ad and ad+size<=0xc0f67000+len(r))
 u.hook_add(UC_HOOK_CODE,hk);u.hook_add(UC_HOOK_MEM_WRITE,wr);u.hook_add(UC_HOOK_MEM_READ,rd)
 u.emu_start(0xc123e52c,0x73000000,count=100000,timeout=500000)
 n=struct.unpack('<I',u.mem_read(0x72001004,4))[0];body=bytes(u.mem_read(0x72001008,n))
 print(data,'steps',len(pcs),'pc',hex(u.reg_read(UC_ARM_REG_PC)),'r0',hex(u.reg_read(UC_ARM_REG_R0)),'marks',marks,'writes',dict(writes),'response',n,'response sha',hashlib.sha256(body).hexdigest(),'mode/flag',u.mem_read(0xc1c8c938,4).hex(),u.mem_read(0xc1cc1024,4).hex())
 assert n==85 and u.reg_read(UC_ARM_REG_R0)==0 and hashlib.sha256(body).hexdigest()=='f387a2ab4834a8f17465d593d63ffe7faa1b38649e3f7e3f35740d8eba644421'
 assert u.reg_read(UC_ARM_REG_PC)==0x73000000 and marks[0][1]==('0x1' if not data else '0x2')
 pcs.clear();writes.clear();marks.clear()
 handle=struct.unpack_from('<I',r,0xc123ec78-0xc0f67000)[0]
 for reg,v in [(UC_ARM_REG_R0,handle),(UC_ARM_REG_R1,0x72003000),(UC_ARM_REG_R2,0x72004000),(UC_ARM_REG_LR,0x73000000)]:u.reg_write(reg,v)
 u.emu_start(0xc123ea74,0x73000000,count=10000,timeout=500000)
 n2=struct.unpack('<I',u.mem_read(0x72004000,4))[0]
 print('readback steps',len(pcs),'r0',hex(u.reg_read(UC_ARM_REG_R0)),'n',n2,'same',bytes(u.mem_read(0x72003000,n2))==body,'writes',dict(writes),'mode/flag',u.mem_read(0xc1c8c938,4).hex(),u.mem_read(0xc1cc1024,4).hex())
 assert n2==n and bytes(u.mem_read(0x72003000,n2))==body and u.reg_read(UC_ARM_REG_R0)==0
 assert struct.unpack('<I',u.mem_read(0xc1c8c938,4))[0]==3 and struct.unpack('<I',u.mem_read(0xc1cc1024,4))[0]==1
print('4/4 PASS negative content and readback only; not valid SXC session')

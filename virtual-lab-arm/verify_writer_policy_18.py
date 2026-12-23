"""Bounded stock 1.8 MP4 writer close and continuation decision."""
from pathlib import Path
import struct,hashlib
from verify_timer import decompress_lzss,BASE,RAM_BASE,HERE
from unicorn import *
from unicorn.arm_const import *
ROM=(HERE.parent/'P1000-1.8-decoded-analysis.bin').read_bytes()
assert hashlib.sha256(ROM).hexdigest()=='20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835'
size=struct.unpack_from('<I',ROM,0x1368)[0]; raw=struct.unpack_from('<I',ROM,0x1460)[0]
RAM=decompress_lzss(ROM[0xc2a900:0xc2a900+size],raw)
STACK=0x70000000; SP=STACK+0x100
CLOSE=0xc11d4d7c; PAGE=0x1000

def run(start,case,kind,rc,idx):
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 end_points={0x328468:'next-file-A',0x3284e8:'next-file-B',0x3280e8:'close-error',0x328774:'terminal',0x328540:'segment-continuation'}
 close_only=case=='close-dispatch'
 if close_only:end_points={start+8:'return-captured'}
 spans=[(start,start+8),(0xd80bc,0xd80c4),(CLOSE,CLOSE+4)] if close_only else [(0x32849c,0x3284b8),(0x32851c,0x328540),(0x328bb4,0x328bc0)]
 mem=set()
 for lo,hi in spans+[(a,a+4) for a in end_points]:
  for pg in range(lo&~0xfff,(hi+0xfff)&~0xfff,PAGE):
   if pg in mem:continue
   mem.add(pg); src,base=(RAM,RAM_BASE) if pg>=RAM_BASE else (ROM,BASE)
   u.mem_map(pg,PAGE,UC_PROT_ALL);u.mem_write(pg,src[pg-base:pg-base+PAGE]);u.mem_protect(pg,PAGE,UC_PROT_READ|UC_PROT_EXEC)
 u.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE);u.mem_write(SP+7,bytes([kind]));u.reg_write(UC_ARM_REG_SP,SP);u.reg_write(UC_ARM_REG_R7,idx)
 u.reg_write(UC_ARM_REG_R5,rc&0xffffffff);u.reg_write(UC_ARM_REG_R0,STACK+0x800);u.reg_write(UC_ARM_REG_R1,STACK+0x900)
 trace=[];out=[];calls=[]
 def hook(uc,addr,n,_):
  if addr in end_points:
   out.append(end_points[addr]);uc.emu_stop();return
  assert any(lo<=addr and addr+n<=hi for lo,hi in spans),hex(addr)
  trace.append(addr)
  if addr==CLOSE:
   calls.append((uc.reg_read(UC_ARM_REG_R0),uc.reg_read(UC_ARM_REG_R1)))
   uc.reg_write(UC_ARM_REG_R0,rc&0xffffffff);uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
 def write(uc,access,addr,n,value,_): raise AssertionError(f'unexpected write {addr:x}')
 u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_WRITE,write)
 u.emu_start(start,0x80000000,count=50,timeout=500000)
 assert len(out)==1
 if close_only:
  assert calls==[(STACK+0x800,STACK+0x900)]
  assert u.reg_read(UC_ARM_REG_R5)==(rc&0xffffffff)
  desired='return-captured'
 elif idx<2: desired='next-file-A' if start==0x32849c else 'next-file-B'
 else:desired='close-error' if rc else 'segment-continuation' if kind==2 else 'terminal'
 assert out[0]==desired,(case,hex(start),kind,rc,idx,out,trace)
 print('PASS',case,hex(start),'type',kind,'close_status',rc,'file_index',idx,'=>',out[0],'ARM steps',len(trace),'I/O mocks',len(calls))
for start in (0x32848c,0x32850c):
 for rc in (0,-1):run(start,'close-dispatch',1,rc,2)
for start in (0x32849c,0x32851c):
 for kind in (1,2):
  for rc in (0,-1):run(start,'last-close-policy',kind,rc,2)
 for rc in (0,-1):run(start,'multi-file-policy',1,rc,0)
print('16 original-stock bounded tests, no firmware edits, no real file writes; close and metadata callback boundary are separate.')


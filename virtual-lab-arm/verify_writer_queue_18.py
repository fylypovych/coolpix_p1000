"""Stock 1.8 sender/receiver dispatch with mocked RTOS queue; no device I/O."""
from pathlib import Path
import struct,hashlib
from verify_timer import BASE,HERE
from unicorn import *
from unicorn.arm_const import *
ROM=(HERE.parent/'P1000-1.8-decoded-analysis.bin').read_bytes()
assert hashlib.sha256(ROM).hexdigest()=='20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835'
PAGE=0x1000; S=0x70000000; SP=S+0x100; DATA=0x71000000; ARR=DATA+0x100; DESC=DATA+0x500; CFG=DATA+0x900; Q=0x1234; EV=0x4321; VALUE=0x11223344
def run(cont,idx):
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 bounds=[(0x30bdb4,0x30bdfc),(0x127494,0x127498),(0xcc38c,0xcc390),(0x328608,0x32865c),(0x110a74,0x110a78),(0x327b44,0x327b48)]
 for pg in {p for lo,hi in bounds for p in range(lo&~0xfff,(hi+0xfff)&~0xfff,PAGE)}:
  u.mem_map(pg,PAGE,UC_PROT_ALL);u.mem_write(pg,ROM[pg-BASE:pg-BASE+PAGE]);u.mem_protect(pg,PAGE,UC_PROT_READ|UC_PROT_EXEC)
 for pg in (S,DATA):u.mem_map(pg,PAGE,UC_PROT_READ|UC_PROT_WRITE)
 def put(a,v):u.mem_write(a,struct.pack('<I',v))
 def get(a):return struct.unpack('<I',bytes(u.mem_read(a,4)))[0]
 def reg(n,v):u.reg_write(n,v)
 def rr(n):return u.reg_read(n)
 d=DESC+112*idx;m=ARR+16*idx
 for off,v in [(0x6c,ARR),(0x50,VALUE),(0xe4,CFG),(0x70,Q),(0x68,EV),(0x40,Q),(0x48,DESC)]:put(SP+off,v)
 put(CFG+0x10,cont);reg(UC_ARM_REG_R3,idx);reg(UC_ARM_REG_IP,d);reg(UC_ARM_REG_SP,SP)
 queue=[];sig=[];trace=[];out=[]
 def hook(uc,a,n,_):
  if a in (0x30bdf8,0x327b44):
   out.append(a);uc.emu_stop();return
  assert any(lo<=a and a+n<=hi for lo,hi in bounds),hex(a)
  trace.append(a)
  if a==0x127494:
   assert rr(UC_ARM_REG_R0)==Q and rr(UC_ARM_REG_R1)==m
   queue.append((m,bytes(uc.mem_read(m,16))))
   reg(UC_ARM_REG_R0,0);reg(UC_ARM_REG_PC,rr(UC_ARM_REG_LR))
  elif a==0xcc38c:
   assert rr(UC_ARM_REG_R0)==EV and rr(UC_ARM_REG_R1)==1; sig.append(1)
   reg(UC_ARM_REG_R0,0);reg(UC_ARM_REG_PC,rr(UC_ARM_REG_LR))
  elif a==0x110a74:
   assert rr(UC_ARM_REG_R0)==Q and rr(UC_ARM_REG_R1)==SP+0x10 and rr(UC_ARM_REG_R2)==0
   ptr,b=queue.pop(0);assert bytes(uc.mem_read(ptr,16))==b
   put(SP+0x10,ptr);reg(UC_ARM_REG_R0,0);reg(UC_ARM_REG_PC,rr(UC_ARM_REG_LR))
 def write(uc,access,a,n,v,_):
  assert (m+4<=a and a+n<=m+13) or a==d and n==1 or (SP<=a and a+n<=SP+0x50),(hex(a),n)
 u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_WRITE,write)
 u.emu_start(0x30bdb4,0x80000000,count=50,timeout=500000)
 assert out==[0x30bdf8] and sig==[1] and len(queue)==1
 expected=2 if cont==1 else 1
 b=queue[0][1];assert struct.unpack_from('<II',b,4)==(idx,VALUE) and b[12]==expected
 assert bytes(u.mem_read(d,1))==b'\x01'
 sender_count=len(trace)
 u.emu_start(0x328608,0x80000000,count=50,timeout=500000)
 assert out==[0x30bdf8,0x327b44] and not queue
 assert get(SP+0x44)==VALUE and rr(UC_ARM_REG_SL)==d and bytes(u.mem_read(SP+7,1))==bytes([expected])
 print('PASS cont',cont,'idx',idx,'message_type',expected,'payload',b.hex(),'sender_steps',sender_count,'receiver_steps',len(trace)-sender_count)
for cont in (0,1):
 for idx in (0,2):run(cont,idx)
print('4 original-stock sender/receiver dispatch tests; actual packet construction and decoding; queue/event mocks only; no physical I/O')


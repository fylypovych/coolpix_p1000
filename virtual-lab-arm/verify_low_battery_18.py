"""Stock 1.8 battery state and internal event boundary, offline only."""
from pathlib import Path
import struct,hashlib
from verify_timer import decompress_lzss,HERE
from unicorn import *
from unicorn.arm_const import *
b=(HERE.parent/'P1000-1.8-decoded-analysis.bin').read_bytes()
assert hashlib.sha256(b).hexdigest()=='20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835'
B=0xbff00; R=0xc0f67000; PAGE=0x1000
r=decompress_lzss(b[0xc2a900:0xc2a900+struct.unpack_from('<I',b,0x1368)[0]],struct.unpack_from('<I',b,0x1460)[0])
assert hashlib.sha256(r).hexdigest()=='20b03fb78b79507ff330f775202591ed649b7382c697e7ca3f65e330276a5416'
BAT=0xc1c01bb4; FLAG=0xc1cfbecc; STORE=0xc1c18af4; AUX=0xc1c08a9c; STK=0x70000000; MSG=0x70001000; STOP=0x70002000
def setup(code_ranges,literals,data):
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 codepages={p for a,z in code_ranges+literals for p in range(a&~(PAGE-1),((z-1)&~(PAGE-1))+PAGE,PAGE)}
 for p in codepages:
  d,o=(r,R) if p>=R else (b,B)
  chunk=d[p-o:p-o+PAGE];assert len(chunk)==PAGE
  u.mem_map(p,PAGE,UC_PROT_ALL);u.mem_write(p,chunk);u.mem_protect(p,PAGE,UC_PROT_READ|UC_PROT_EXEC)
 for p in {a&~(PAGE-1) for a,n in data}:u.mem_map(p,PAGE,UC_PROT_READ|UC_PROT_WRITE)
 u.mem_map(STOP,PAGE,UC_PROT_READ|UC_PROT_EXEC)
 return u
def run(u,start,code_ranges,literals,data,writes,ends):
 steps=[];finish=[]
 def contained(a,n,rs):return any(lo<=a and a+n<=hi for lo,hi in rs)
 def co(uc,a,n,_):
  if a in ends:finish.append(a);uc.emu_stop();return
  assert contained(a,n,code_ranges),hex(a);steps.append(a)
 def rd(uc,ac,a,n,v,_):assert contained(a,n,literals+[(p,p+s)for p,s in data]),('read',hex(a),n)
 def wr(uc,ac,a,n,v,_):assert contained(a,n,writes),('write',hex(a),n)
 for kind,cb in [(UC_HOOK_CODE,co),(UC_HOOK_MEM_READ,rd),(UC_HOOK_MEM_WRITE,wr)]:u.hook_add(kind,cb)
 u.emu_start(start,max(ends)+4,timeout=500_000,count=1000)
 assert len(finish)==1,steps
 return finish[0],len(steps)
def source(level):
 cr=[(0xcf0a0,0xcf0cc)]
 lr=[(0xcf0a4+8-0x3d4,0xcf0a4+12-0x3d4),(0xcf0bc+8+0x800,0xcf0bc+12+0x800)]
 assert struct.unpack_from('<I',b,lr[0][0]-B)[0]==STORE
 assert struct.unpack_from('<I',b,lr[1][0]-B)[0]==FLAG
 d=[(BAT,4),(STORE,4),(FLAG,1)]
 u=setup(cr,lr,d);u.mem_write(BAT,struct.pack('<I',level));u.reg_write(UC_ARM_REG_R7,BAT-0x50);u.reg_write(UC_ARM_REG_SL,1)
 dest,n=run(u,0xcf0a0,cr,lr,d,[(STORE,STORE+4),(FLAG,FLAG+1)],{0xcf0c8,0xcf0f8})
 flag=bytes(u.mem_read(FLAG,1))[0];assert flag==(0x25 if level<=5 else 0)
 assert dest==(0xcf0c8 if level<=5 else 0xcf0f8)
 assert struct.unpack('<I',u.mem_read(STORE,4))[0]==level
 print('SOURCE PASS',level,'flag',hex(flag),'stop',hex(dest),'steps',n)
 return flag
def event(flag):
 cr=[(0xc1120cf0,0xc1120f98),(0xc123f608,0xc123f614),(0xc0f6f5d0,0xc0f6f624),(0xc0f67020,0xc0f67028),(0xc1122528,0xc1122534),(0xc1174bd0,0xc1174bdc)]
 lr=[(0xc11217d4,0xc11217dc),(0xc11217e0,0xc11217e8),(0xc11217ec,0xc1121810),(0x4d8250,0x4d82c2),(0xc1120ba0,0xc1120bc0)]
 for addr,size in [(0xc1120cf8,4),(0xc1120da4,4),(0xc1120db4,4),(0xc1120f7c,4),(0xc1120f84,4)]:
  w=struct.unpack_from('<I',r,addr-R)[0];p=addr+8+(w&0xfff)*(1 if w&(1<<23) else -1);lr.append((p,p+size))
 d=[(FLAG,1),(AUX,4),(STK,PAGE),(MSG,8)]
 u=setup(cr,lr,d);u.mem_write(FLAG,bytes([flag]));u.mem_write(MSG,b'\xa5'*8);u.reg_write(UC_ARM_REG_R0,MSG);u.reg_write(UC_ARM_REG_SP,STK+0x800);u.reg_write(UC_ARM_REG_LR,STOP)
 dest,n=run(u,0xc1120cf0,cr,lr,d,[(FLAG,FLAG+1),(AUX,AUX+4),(STK,STK+PAGE),(MSG+2,MSG+4)],{STOP})
 out=bytes(u.mem_read(MSG,8));status=u.reg_read(UC_ARM_REG_R0);newflag=bytes(u.mem_read(FLAG,1))[0]
 assert status==(1 if flag else 0),(status,flag)
 assert out[2:4]==({0:b'\xa5\xa5',1:b'\x0c\x0a',0x25:b'\x0c\x0d'}[flag]),(flag,out)
 assert newflag==0 and out[:2]+out[4:]==b'\xa5'*6
 print('EVENT PASS',hex(flag),'result',status,'pair',out[2:4].hex(),'steps',n)
for x in [0,5,6,100]:
 f=source(x);event(f)
event(1)
print('9/9 stock boundary checks; no device operation, no downstream recorder close.')


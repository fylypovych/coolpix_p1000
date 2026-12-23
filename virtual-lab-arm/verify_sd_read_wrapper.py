"""Offline stock SD bounded-read control flow, using simulated SD I/O only.
Does NOT emulate SD hardware or exercise normal-mode mount. Test is read-only
with respect to source firmware binaries. No file generated for camera.
"""
from pathlib import Path
import sys, struct, hashlib
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'deps'))
from unicorn import *
from unicorn.arm_const import *
ROM_BASE=0xbff00
RAM_BASE=0xc0f67000
STOP=0x70000000
STACK=0x71000000
DATA=0x72000000
ERR=0xc1c768b0

def run(case, length, open_r=0, read_r=0, close_r=0):
    b=(HERE.parent/'P1000-1.9-decoded-analysis.bin').read_bytes()
    ram=(HERE.parent/'root-ram-data.bin').read_bytes()
    assert hashlib.sha256(b).hexdigest()=='84c3837702e70e378c5caaf0db92e07d1c77af922422e9f32043f3a51624fcee'
    assert hashlib.sha256(ram).hexdigest()=='c6fde28012aba24ff111ab1c9f1a4a16c71cde6e25b43e09f8969b960a0c1d8d'
    c=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    c.ctl_set_cpu_model(UC_CPU_ARM_926)
    # Map original code pages only. Host fixture memory is separate.
    page_set=set()
    ranges=[(0x1507c0,0x150830),(0x150e90,0x150ecc+4),(0x151d54,0x151d64),
      (0x117740,0x11774c),(0x3f8408,0x3f8414),(0x416214,0x416220),
      (0x409df0,0x409dfc),(0xc85c4,0xc85cc),(0xc24ec,0xc24f4),
      (0xc250c,0xc251c),(0xc2524,0xc252c),(0xc2534,0xc253c),
      (0xc0f6ee64,0xc0f6ee70),(0xc0f6eae0,0xc0f6eb94)]
    ios={0xc115c3d0:'open',0xc115c0a8:'length',0xc115b6f0:'read',0xc115c4e0:'close'}
    for lo,hi in ranges+[(a,a+4) for a in ios]:
        for page in range(lo&~0xfff, (hi+0xfff)&~0xfff, 0x1000):
            if page in page_set:continue
            page_set.add(page)
            c.mem_map(page,0x1000,UC_PROT_ALL)
            data,base=(ram,RAM_BASE) if page>=RAM_BASE else (b,ROM_BASE)
            c.mem_write(page,data[page-base:page-base+0x1000])
            c.mem_protect(page,0x1000,UC_PROT_READ|UC_PROT_EXEC)
    c.mem_map(STOP,0x1000,UC_PROT_READ|UC_PROT_EXEC)
    c.mem_map(STACK,0x1000,UC_PROT_READ|UC_PROT_WRITE)
    c.mem_map(DATA,0x1000,UC_PROT_READ|UC_PROT_WRITE)
    c.mem_map(ERR&~0xfff,0x1000,UC_PROT_READ|UC_PROT_WRITE)
    filename=DATA+0x100; buf=DATA+0x200; limit=16
    c.mem_write(filename,b'FIXTURE TXT\0')
    c.mem_write(buf-4,b'X'*24)
    payload=bytes(range(1,1+min(length,limit)))
    steps=0;done=False;trace=[]
    def code(uc,pc,size,_):
        nonlocal steps,done
        steps+=1
        if steps>250:raise RuntimeError('step bound')
        if pc==STOP:
            done=True;uc.emu_stop();return
        if pc in ios:
            name=ios[pc]; trace.append(name)
            r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1)
            if name=='open':
                assert (r0,r1)==(filename,0)
                rv=open_r
            elif name=='length':rv=length
            elif name=='read':
                assert (r0,r1)==(buf,length)
                if read_r==0:uc.mem_write(buf,payload)
                rv=read_r
            else:
                assert r0==0
                rv=close_r
            uc.reg_write(UC_ARM_REG_R0,rv)
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR));return
        if not any(lo<=pc and pc+size<=hi for lo,hi in ranges):raise RuntimeError(f'unexpected execute {pc:x}')
    def w(uc,acc,a,size,val,_):
        if not (STACK<=a and a+size<=STACK+0x1000 or buf<=a and a+size<=buf+limit or a==ERR and size==4):
            raise RuntimeError(f'unexpected write {a:x}')
    c.hook_add(UC_HOOK_CODE,code);c.hook_add(UC_HOOK_MEM_WRITE,w)
    for reg,val in [(UC_ARM_REG_R0,filename),(UC_ARM_REG_R1,buf),(UC_ARM_REG_R2,limit),
                    (UC_ARM_REG_SP,STACK+0xff0),(UC_ARM_REG_LR,STOP)]:
        c.reg_write(reg,val)
    c.emu_start(0x1507c0,STOP+4,count=300,timeout=500000)
    assert done
    rv=c.reg_read(UC_ARM_REG_R0); err=struct.unpack('<I',bytes(c.mem_read(ERR,4)))[0]
    assert bytes(c.mem_read(buf-4,4))==b'XXXX' and bytes(c.mem_read(buf+limit,4))==b'XXXX'
    expected={'success':(['open','length','read','close'],0,0),
         'empty':(['open','length','read','close'],0,0),
         'exact':(['open','length','read','close'],0,0),
         'too_long':(['open','length'],0xffffffff,0x4cf),
         'open_error':(['open'],0xffffffff,0x4c9),
         'read_error':(['open','length','read'],0xffffffff,0x4d4),
         'close_error':(['open','length','read','close'],0xffffffff,0x4da)}
    assert (trace,rv,err)==expected[case],(case,trace,rv,hex(err))
    print(case,trace,hex(rv),hex(err),'steps',steps)
if __name__=='__main__':
    for args in [('success',5),('empty',0),('exact',16),('too_long',17),('open_error',5,1),('read_error',5,0,1),('close_error',5,0,0,1)]:
        run(*args)

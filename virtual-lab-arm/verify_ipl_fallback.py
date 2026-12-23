"""Offline stock IPL fallback, with real partition table and simulated failure.
No storage access, no firmware modification and no payload execution.
"""
from verify_timer import HERE, VERSIONS, hashlib, struct, STACK, PAGE, STOP
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_HOOK_INTR
from unicorn.arm_const import *
IPL=0x10000000
PT=0x71000000
CTX=0x71001000
OUT=0x71002000
FIRM=0x10000012
BOOT=0x10000010


def select_driver(ipl, mode):
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(IPL,len(ipl),UC_PROT_ALL);cpu.mem_write(IPL,ipl);cpu.mem_protect(IPL,len(ipl),UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(CTX,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(STOP,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_write(CTX+0x100,struct.pack('<I',mode))
    cpu.reg_write(UC_ARM_REG_R0,CTX);cpu.reg_write(UC_ARM_REG_R1,CTX+0x100)
    cpu.reg_write(UC_ARM_REG_SP,STACK+PAGE-16);cpu.reg_write(UC_ARM_REG_LR,STOP)
    done=False
    def code(uc,addr,size,_):
        nonlocal done
        if addr==STOP:done=True;uc.emu_stop();return
        if not (IPL+0x3f30<=addr<IPL+0x40a0 or IPL+0x6ea0<=addr<IPL+0x6f54):
            raise RuntimeError(f'unexpected execute {addr:#x}')
    def write(uc,access,addr,size,value,_):
        if not any(lo<=addr and addr+size<=hi for lo,hi in [(STACK,STACK+PAGE),(CTX,CTX+0x2c)]):
            raise RuntimeError(f'unexpected write {addr:#x}')
    cpu.hook_add(UC_HOOK_CODE,code);cpu.hook_add(UC_HOOK_MEM_WRITE,write)
    cpu.emu_start(IPL+0x3f30,STOP+PAGE,timeout=500_000,count=1000)
    assert done
    result=cpu.reg_read(UC_ARM_REG_R0)
    ctx=bytes(cpu.mem_read(CTX,0x2c))
    assert result==(0 if mode==3 else 4),(mode,result)
    assert struct.unpack_from('<I',ctx,0x20)[0]==(IPL+0x59a0 if mode==3 else 0)
    return result,ctx

def run(version, scenario):
    p=HERE.parent/f'P1000-{version}-decoded-analysis.bin'
    b=p.read_bytes()
    assert hashlib.sha256(b).hexdigest()==VERSIONS[version]
    off=b.index(b'IPL LENGTH=')+0x100
    tbl=b.index(b'PTBL LENGTH=')+0x100
    ipl=b[off:off+0x20000]
    table=bytearray(b[tbl:tbl+0x1000])
    assert table[:4]==b'@PEI'
    count,=struct.unpack_from('<I',table,8)
    entries=[struct.unpack_from('<6I',table,12+i*24) for i in range(count)]
    assert entries[0][0]==BOOT and entries[1][0]==FIRM
    if scenario=='missing_boot':
        # Isolated fixture only: omit BOOT entry without touching disk/firmware.
        table[12:12+(count-1)*24]=table[36:36+(count-1)*24]
        struct.pack_into('<I',table,8,count-1)
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(IPL,len(ipl),UC_PROT_ALL);cpu.mem_write(IPL,ipl);cpu.mem_protect(IPL,len(ipl),UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(0x23000000,PAGE,UC_PROT_ALL);cpu.mem_write(0x23000190,ipl[0x8200:0x8200+17*8]);cpu.mem_protect(0x23000000,PAGE,UC_PROT_READ)
    cpu.mem_map(PT,PAGE,UC_PROT_ALL);cpu.mem_write(PT,bytes(table));cpu.mem_protect(PT,PAGE,UC_PROT_READ)
    cpu.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(CTX,PAGE,UC_PROT_ALL);cpu.mem_write(CTX,select_driver(ipl,3)[1]);cpu.mem_protect(CTX,PAGE,UC_PROT_READ)
    cpu.mem_map(OUT,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(STOP,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    frame=STACK+0x200
    cpu.mem_write(frame+0x1c,struct.pack('<8I',0,0,0,0,0,0,0,STOP))
    for reg,val in [(UC_ARM_REG_R0,0 if scenario=='firm_success' else 1),(UC_ARM_REG_R5,PT),(UC_ARM_REG_R6,CTX),(UC_ARM_REG_R7,FIRM),(UC_ARM_REG_FP,OUT),(UC_ARM_REG_SP,frame)]:
        cpu.reg_write(reg,val)
    trace=[];loaded=[];lookups=[];stubs=[];outcome=None;args=None
    intervals=[(0x174c,0x17f0),(0x56a4,0x5840),(0x3dec,0x3ee8),(0x13bc,0x15fc),(0x59a0,0x59d0)]
    def code(uc,addr,size,_):
        nonlocal outcome,args
        if addr==STOP:
            outcome='return';uc.emu_stop();return
        o=addr-IPL
        trace.append(o)
        if o==0x6194:
            outcome='nor-read-boundary'
            args=tuple(uc.reg_read(reg) for reg in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3))
            uc.emu_stop();return
        if o==0x17b4:
            outcome='firm-descriptor-accepted';uc.emu_stop();return
        if o==0x56a4:loaded.append(uc.reg_read(UC_ARM_REG_R1))
        if o==0x3dec:lookups.append(uc.reg_read(UC_ARM_REG_R2))
        if o in (0x46d8,0x4160,0x41d4,0x44b4,0x6208):
            # External logger and timer APIs only.
            stubs.append(o)
            if o in (0x4160,0x44b4):
                dst=uc.reg_read(UC_ARM_REG_R1)
                assert STACK<=dst<=STACK+PAGE-8
                uc.mem_write(dst,struct.pack('<II',0,0))
            uc.reg_write(UC_ARM_REG_R0,0)
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR));return
        if not any(lo<=o and o+size<=hi for lo,hi in intervals):
            raise RuntimeError(f'unexpected execute {addr:#x}')
    def read(uc,access,addr,size,value,_):
        if not any(lo<=addr and addr+size<=hi for lo,hi in [(STACK,STACK+PAGE),(PT,PT+PAGE),(CTX,CTX+PAGE),(IPL,IPL+len(ipl)),(0x23000190,0x23000190+17*8)]):
            raise RuntimeError(f'unexpected read {addr:#x}')
    def write(uc,access,addr,size,value,_):
        if not STACK<=addr<=STACK+PAGE-size:
            raise RuntimeError(f'unexpected write {addr:#x}')
    def invalid(uc,access,addr,size,value,_):raise RuntimeError(f'unexpected access {addr:#x} type={access}')
    def intr(uc,num,_):raise RuntimeError(f'interrupt {num}')
    for event,cb in [(UC_HOOK_CODE,code),(UC_HOOK_MEM_READ,read),(UC_HOOK_MEM_WRITE,write),(UC_HOOK_MEM_INVALID,invalid),(UC_HOOK_INTR,intr)]:cpu.hook_add(event,cb)
    try: cpu.emu_start(IPL+0x174c,STOP+PAGE,timeout=500_000,count=1000)
    except Exception:
        print("DEBUG", [hex(x) for x in trace[-12:]], hex(cpu.reg_read(UC_ARM_REG_PC)), hex(cpu.reg_read(UC_ARM_REG_SP)));raise
    if scenario=='fallback':
        assert outcome=='nor-read-boundary' and loaded==[BOOT] and lookups==[BOOT]
        assert args[:3]==(0x40000000,entries[0][4]*512,entries[0][5]*512),args
    elif scenario=='missing_boot':
        assert outcome=='return' and loaded==[BOOT] and lookups==[BOOT]
        assert cpu.reg_read(UC_ARM_REG_R0)==1
    else:
        assert outcome=='firm-descriptor-accepted' and loaded==[] and lookups==[FIRM]
    return outcome, len(trace), args, len(stubs)

if __name__=='__main__':
    for v in ('1.6','1.9'):
        b=(HERE.parent/f'P1000-{v}-decoded-analysis.bin').read_bytes()
        i=b.index(b'IPL LENGTH=')+0x100
        for mode in range(4):
            result,_=select_driver(b[i:i+0x20000],mode)
            print('PASS',v,'driver',mode,'result',result)
        for scenario in ('fallback','missing_boot','firm_success'):
            print('PASS',v,scenario,run(v,scenario))
    print('Actual ARM partition lookup and fallback, simulated initial FIRM result; no physical read or SD simulation.')

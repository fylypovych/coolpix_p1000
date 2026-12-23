"""Offline stock updater control-flow microbenchmark.

Starts at selected original instructions after a validation result, or at the
final dispatch with a simulated state byte. No validation result is forged
in a firmware image. Inputs are registers only. No flash routine runs, no
payload is loaded, and no camera I/O occurs. This is not a full updater boot.
"""
from verify_timer import HERE, BASE, PAGE, VERSIONS, STACK, STOP, hashlib, struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_HOOK_INTR
from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R5, UC_ARM_REG_SL, UC_ARM_REG_SP
STATE=0x71000000
META=0x71001000

def run(version, scenario, value):
    path=HERE.parent/f'P1000-{version}-decoded-analysis.bin'
    original=path.read_bytes()
    assert hashlib.sha256(original).hexdigest()==VERSIONS[version]
    shift=0 if version=='1.9' else -0x10
    def A(off): return BASE+off+shift
    ends=(A(0x8e264),A(0x8e270))
    writer_call=A(0x8e0bc)
    intervals=[(A(0x8e194),A(0x8e19c)),(A(0x8e228),A(0x8e230)),(A(0x8e244),A(0x8e270)),(A(0x8e0b4),writer_call+4)]
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    for p in sorted({lo&~(PAGE-1) for lo,hi in intervals}):
        cpu.mem_map(p,PAGE,UC_PROT_ALL)
        cpu.mem_write(p,original[p-BASE:p-BASE+PAGE])
        cpu.mem_protect(p,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(STOP,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(STATE,PAGE,UC_PROT_ALL);cpu.mem_write(STATE,bytes([value]) if scenario=='dispatch' else b'\x00');cpu.mem_protect(STATE,PAGE,UC_PROT_READ)
    cpu.mem_map(META,PAGE,UC_PROT_ALL);cpu.mem_write(META,struct.pack('<III',16,0,0x72000000));cpu.mem_protect(META,PAGE,UC_PROT_READ)
    frame=STACK+0x100
    cpu.mem_write(frame+0x70,struct.pack('<8I',0,0,0,0,0,0,0,STOP))
    cpu.reg_write(UC_ARM_REG_R5,META);cpu.reg_write(UC_ARM_REG_SL,STATE)
    cpu.reg_write(UC_ARM_REG_R0,value if scenario!='dispatch' else 0)
    cpu.reg_write(UC_ARM_REG_SP,frame)
    trace=[];outcome=None
    def code(uc,addr,size,_):
        nonlocal outcome
        if addr==STOP:
            outcome='return';uc.emu_stop();return
        if addr==writer_call:
            outcome='stock-flash-call-boundary';uc.emu_stop();return
        if not any(lo<=addr and addr+size<=hi for lo,hi in intervals):
            raise RuntimeError(f'unexpected execute {addr:#x}')
        trace.append(addr-BASE)
    def read(uc,access,addr,size,value,_):
        if not any(lo<=addr and addr+size<=hi for lo,hi in [(STACK,STACK+PAGE),(STATE,STATE+1),(META,META+12)]):
            raise RuntimeError(f'unexpected read {addr:#x}')
    def write(uc,access,addr,size,value,_):
        raise RuntimeError(f'unexpected memory write {addr:#x}')
    def invalid(uc,access,addr,size,value,_):
        raise RuntimeError(f'unexpected access {addr:#x} type={access}')
    def intr(uc,num,_): raise RuntimeError(f'interrupt {num}')
    for event,cb in [(UC_HOOK_CODE,code),(UC_HOOK_MEM_READ,read),(UC_HOOK_MEM_WRITE,write),(UC_HOOK_MEM_INVALID,invalid),(UC_HOOK_INTR,intr)]:cpu.hook_add(event,cb)
    entry={'metadata_reject':A(0x8e194),'component_reject':A(0x8e228),'dispatch':A(0x8e244)}[scenario]
    cpu.emu_start(entry,STOP+PAGE,timeout=500_000,count=100)
    assert outcome is not None
    if scenario=='dispatch' and value in (1,2,3):
        assert outcome=='stock-flash-call-boundary'
        assert cpu.reg_read(UC_ARM_REG_R1)==0x72000000
        assert cpu.reg_read(UC_ARM_REG_R2)==16
    else:
        assert outcome=='return'
        assert cpu.reg_read(UC_ARM_REG_R0)==0xffffffff
        assert cpu.reg_read(UC_ARM_REG_SP)==frame+0x90
    assert hashlib.sha256(path.read_bytes()).hexdigest()==VERSIONS[version]
    return outcome,len(trace)

if __name__=='__main__':
    for candidate in ('1.6','1.9'):
        for scenario,value in [('metadata_reject',0xffffffff),('component_reject',0),('dispatch',0),('dispatch',1),('dispatch',2),('dispatch',3)]:
            print(f'PASS {candidate}, {scenario}({value}): {run(candidate,scenario,value)}')
    print('No SD payload execution or flash routines. Validation outcomes and state inputs simulated; original control flow executed.')

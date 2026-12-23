"""Offline stock UI precheck-result dispatch, not a physical update test."""
from verify_version_parse import run as version_parse
from verify_timer import HERE, VERSIONS, hashlib, PAGE, RAM_BASE, STACK
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_EXEC, UC_HOOK_CODE
from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_R5, UC_ARM_REG_SP

def prompt(result):
    ram=(HERE.parent/'root-ram-data.bin').read_bytes()
    assert hashlib.sha256(ram).hexdigest()=='c6fde28012aba24ff111ab1c9f1a4a16c71cde6e25b43e09f8969b960a0c1d8d'
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    page=0xc1170000;cpu.mem_map(page,PAGE,UC_PROT_ALL)
    cpu.mem_write(page,ram[page-RAM_BASE:page-RAM_BASE+PAGE])
    cpu.mem_protect(page,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    cpu.reg_write(UC_ARM_REG_R5,result & 0xffffffff);cpu.reg_write(UC_ARM_REG_SP,STACK+PAGE-16)
    state=None
    def code(uc,addr,size,_):
        nonlocal state
        if addr in (0xc1170e24,0xc1170e6c,0xc1170e84):
            state={0xc1170e24:'accepted-precheck-ui',0xc1170e6c:'error-ui',0xc1170e84:'other-status'}[addr];uc.emu_stop()
        elif addr not in (0xc1170e1c,0xc1170e20,0xc1170e64,0xc1170e68):
            raise RuntimeError(f'unexpected execute {addr:#x}')
    cpu.hook_add(UC_HOOK_CODE,code)
    cpu.emu_start(0xc1170e1c,0xc1170e90,count=10)
    assert state
    return state

if __name__=='__main__':
    for candidate in ('1.6','1.9'):
        parsed,steps=version_parse(candidate)
        # Parser tail shows valid display text, *not* full precheck.
        # Explicitly assume successful complete precheck here.
        outcome=prompt(1)
        assert outcome=='accepted-precheck-ui'
        print(f'PASS {candidate}: actual DVR parse {parsed}; IF complete precheck returns 1, original UI branch -> {outcome}')
    for value,expected in [(-1,'error-ui'),(0,'other-status')]:
        assert prompt(value)==expected
        print(f'PASS precheck result {value}: {expected}')
    print('No full update/file validation, UI display, Flash write or physical downgrade tested.')

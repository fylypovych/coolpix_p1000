"""Stock P1000 v1.8: bounded offline disk-capacity decision test.
No physical camera, no firmware modifications, no hardware I/O.
"""
import hashlib, struct
from verify_timer import decompress_lzss,HERE
from unicorn import (
    Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN,
    UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
    UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID,
)
from unicorn.arm_const import *
EXPECTED_SHA="20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835"
ROM_BASE=0xBFF00
ENTRY=0x30AEF4
STOP=0x30B06C

def run(firmware,ram,label,capacity,expected_flag):
    stack=0x71000000
    fixture=0x72000000
    array=fixture
    context=fixture+0x1000
    index=fixture+0x3000
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    def map_code(address,data):
        cpu.mem_map(address,len(data),UC_PROT_ALL)
        cpu.mem_write(address,data)
        cpu.mem_protect(address,len(data),UC_PROT_READ|UC_PROT_EXEC)
    for page in [0x30A000,0x30B000,0x2F7000,0x3FF000,0xC2000]:
        off=page-ROM_BASE
        map_code(page,firmware[off:off+0x1000])
    map_code(0xC0F6E000,ram[0x7000:0x8000])
    # External capacity provider and logger: replaced at entry only.
    for address in [0x328000,0x308000]:
        cpu.mem_map(address,0x1000,UC_PROT_READ|UC_PROT_EXEC)
    for address in [0xC0E9D000,0xC1C97000,stack]:
        cpu.mem_map(address,0x1000,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(fixture,0x4000,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_write(0xC0E9D034,struct.pack("<I",context))
    cpu.mem_write(0xC1C97464,struct.pack("<Q",2048))
    cpu.mem_write(array,struct.pack("<12I",*([64]*11+[0])))
    cpu.mem_write(context+0x334,struct.pack("<I",1))
    cpu.mem_write(context+0xCE,b"\x01")
    cpu.mem_write(index,struct.pack("<I",0))
    for register,value in [(UC_ARM_REG_R0,array),(UC_ARM_REG_R1,0),(UC_ARM_REG_R2,2048),(UC_ARM_REG_R3,0),(UC_ARM_REG_SP,stack+0x800),(UC_ARM_REG_LR,0x73000000)]:
        cpu.reg_write(register,value)
    steps=0; result=[]; stubs=[]; trace=[]
    def hook_code(uc,pc,size,userdata):
        nonlocal steps
        steps+=1
        if pc==0x328A48:
            pointer=uc.reg_read(UC_ARM_REG_R0)
            assert stack<=pointer<=stack+0x1000-24
            uc.mem_write(pointer,struct.pack("<3Q",capacity,0,0))
            uc.reg_write(UC_ARM_REG_R0,index)
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
            stubs.append("capacity")
            return
        if pc==0x308788:
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
            stubs.append("log")
            return
        if pc==STOP:
            result.append((uc.reg_read(UC_ARM_REG_R8),uc.reg_read(UC_ARM_REG_R6),uc.reg_read(UC_ARM_REG_R7),struct.unpack("<4I",uc.mem_read(context+0x35C,16))))
            uc.emu_stop()
            return
        if pc in [0x30B018,0x30B01C,0x30B020,0x30B034]:
            trace.append(hex(pc))
        if not (ENTRY<=pc<STOP or 0x2F7130<=pc<=0x2F7138 or 0x3FF9D8<=pc<=0x3FF9E0 or pc==0xC25E4 or 0xC0F6EDD4<=pc<=0xC0F6EE70):
            raise RuntimeError(f"Unexpected PC {pc:#x}")
    def hook_write(uc,access,address,size,value,userdata):
        if not (stack<=address and address+size<=stack+0x1000 or fixture<=address and address+size<=fixture+0x4000):
            raise RuntimeError(f"Unexpected write {address:#x}")
    def hook_invalid(uc,access,address,size,value,userdata):
        print("bad",hex(address),"pc",hex(uc.reg_read(UC_ARM_REG_PC)))
        return False
    cpu.hook_add(UC_HOOK_CODE,hook_code)
    cpu.hook_add(UC_HOOK_MEM_WRITE,hook_write)
    cpu.hook_add(UC_HOOK_MEM_INVALID,hook_invalid)
    cpu.emu_start(ENTRY,0x73000000,count=1000,timeout=500_000)
    assert len(result)==1,(label,result)
    assert result[0][0]==expected_flag,result
    assert result[0][1]==2624,result
    print(label,capacity,result,stubs,[steps],trace)

def main():
    firmware_path=HERE.parent/'P1000-1.8-decoded-analysis.bin'
    firmware=firmware_path.read_bytes()
    assert hashlib.sha256(firmware).hexdigest()==EXPECTED_SHA
    packed=struct.unpack_from('<I',firmware,0x1368)[0]
    unpacked=struct.unpack_from('<I',firmware,0x1460)[0]
    ram=decompress_lzss(firmware[0xC2A900:0xC2A900+packed],unpacked)
    assert len(ram)==0x2EE448
    for label,available,flag in [("insufficient",1,2),("sufficient",1<<20,0),("highword",1<<32,0)]:
        run(firmware,ram,label,available,flag)
    assert hashlib.sha256(firmware_path.read_bytes()).hexdigest()==EXPECTED_SHA
    print("3/3 PASS; firmware SHA-256 unchanged")

if __name__=="__main__":
    main()


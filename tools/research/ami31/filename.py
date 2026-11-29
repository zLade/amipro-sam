"""Exercise the new 3.1 filename guard with only its path-component service modelled."""
import json
import struct
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE
from unicorn.x86_const import *
from editor_loader import Linked
from inputs import input_path


def run(module,name):
    cpu=Uc(UC_ARCH_X86,UC_MODE_16)
    cpu.mem_map(0x10000,0x50000)
    code=module.code[9]
    assert module.callee(9,0x225)==(9,0x85f)
    assert module.callee(9,0x875)==(32,0x16d)
    assert code[0x87a:0x87e]==b"\x80\x7e\x9a\x7e"
    image=bytearray(code)
    image[0x875:0x87a]=b"\x9a\x00\x00\x00\x20"
    cpu.mem_write(0x10000,bytes(image))
    cpu.mem_write(0x20000,b"\xca\x06\x00")
    cpu.mem_write(0x36000,name+b"\0")
    cpu.mem_write(0x4e000,struct.pack("<2H",0xfff0,0x6000))
    for r,v in [(UC_X86_REG_CS,0x1000),(UC_X86_REG_DS,0x3000),(UC_X86_REG_SS,0x4000),
                (UC_X86_REG_ES,0x3000),(UC_X86_REG_SP,0xe000)]:
        cpu.reg_write(r,v)
    result={}
    def hook(uc,pc,size,user):
        if pc==0x20000:
            sp=uc.reg_read(UC_X86_REG_SP)
            mode,source,dest=struct.unpack("<3H",uc.mem_read(0x40000+sp+4,6))
            assert mode==1 and source==0x6000
            uc.mem_write(0x40000+dest,name+b"\0")
        elif pc in (0x1088a,0x1097d):
            result.update(branch="tilde_path" if pc==0x1088a else "ordinary_path",stop=hex(pc-0x10000))
            if pc==0x1088a:
                uc.emu_stop()
    cpu.hook_add(UC_HOOK_CODE,hook)
    cpu.emu_start(0x1085f,0x1fff0,count=1000)
    if result["branch"]=="ordinary_path":
        assert cpu.reg_read(UC_X86_REG_IP)==0xfff0
        result["AX"]=cpu.reg_read(UC_X86_REG_AX)
        assert result["AX"]==0
    return result


def main():
    m=Linked(input_path("AMIPRO.EXE"))
    out={name:run(m,name.encode()) for name in ("REPORT.SAM","~REPORT.SAM","X~REPORT.SAM","~")}
    assert [v["branch"] for v in out.values()]==["ordinary_path","tilde_path","ordinary_path","tilde_path"]
    print(json.dumps(out, indent=2))
    print("4 native filename-guard cases passed, path-component extraction modelled")


if __name__=="__main__":
    main()

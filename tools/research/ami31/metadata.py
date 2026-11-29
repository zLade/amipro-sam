"""Differential execution of native SAM metadata helpers with an in-memory line source."""
import json
import struct

from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE
from unicorn.x86_const import (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_SS, UC_X86_REG_ES,
                               UC_X86_REG_SP, UC_X86_REG_AX, UC_X86_REG_IP)
from editor_loader import Linked
from inputs import input_path


class Probe:
    def __init__(self):
        self.module=m=Linked(input_path("AMIPRO.EXE"))
        self.reader=12
        self.writer=0x3a
        self.crt=5
        self.number,self.decode,self.encode,self.fmt,self.io=(
            (0x345e,0x3383,0xbf5,0xca8,0x1172))
        sels={self.crt:0x1000,self.reader:0x2000,self.writer:0x3000}
        self.images={}
        for seg,sel in sels.items():
            code=bytearray(m.code[seg])
            for (s,at),(target,off) in m.links.items():
                if s==seg and target in sels and at>0 and code[at-1]==0x9a:
                    struct.pack_into("<HH",code,at,off,sels[target])
            self.images[sel*16]=bytes(code)
        self.data=m.segs[max(m.segs)]
        self.flags=(0x3c,0x21b7)

    def run(self,mode,text):
        cpu=Uc(UC_ARCH_X86,UC_MODE_16)
        cpu.mem_map(0x10000,0x50000)
        for base,image in self.images.items():
            cpu.mem_write(base,image)
        cpu.mem_write(0x40000,self.data)
        for a in self.flags:
            cpu.mem_write(0x40000+a,b"\0")
        cpu.mem_write(0x46000,b"\xef\xbe")
        sel=0x3000 if mode=="encode" else 0x2000
        for reg,val in [(UC_X86_REG_CS,sel),(UC_X86_REG_DS,0x4000),(UC_X86_REG_ES,0x4000),
                        (UC_X86_REG_SS,0x4000),(UC_X86_REG_SP,0xed00)]:
            cpu.reg_write(reg,val)
        context=0x0123
        cpu.mem_write(0x4ed00,struct.pack("<5H",0,0x5000,0x6000,context,0))
        def zstring(at):
            data=bytes(cpu.mem_read(0x40000+at,256))
            return data[:data.index(0)]
        served=[]
        def read_line(uc,pc,size,user):
            sp=uc.reg_read(UC_X86_REG_SP)
            dst,cap,ctx=struct.unpack("<3H",uc.mem_read(0x40000+sp+4,6))
            assert cap==256 and ctx==context
            served.append(True)
            if text is not None:
                assert len(text)<cap
                uc.mem_write(0x40000+dst,text+b"\0")
            uc.reg_write(UC_X86_REG_AX,int(text is not None))
        cpu.mem_write(0x10000+self.io,b"\xcb")
        cpu.hook_add(UC_HOOK_CODE,read_line,begin=0x10000+self.io,end=0x10000+self.io)
        if mode=="encode":
            cpu.mem_write(0x46000,text+b"\0")
            assert self.images[0x30000][self.fmt]==0x9a
            cpu.emu_start(0x30000+self.encode,0x30000+self.fmt,count=30000)
            assert cpu.reg_read(UC_X86_REG_IP)==self.fmt and not served
            sp=cpu.reg_read(UC_X86_REG_SP)
            tmp=struct.unpack("<H",cpu.mem_read(0x40000+sp+4,2))[0]
            return zstring(tmp)
        start=self.number if mode=="number" else self.decode
        cpu.emu_start(0x20000+start,0x50000,count=30000)
        assert cpu.reg_read(UC_X86_REG_CS)==0x5000 and cpu.reg_read(UC_X86_REG_IP)==0
        assert cpu.reg_read(UC_X86_REG_SP)==0xed08 and served==[True]
        value=(struct.unpack("<H",cpu.mem_read(0x46000,2))[0] if mode=="number" else zstring(0x6000))
        return cpu.reg_read(UC_X86_REG_AX),value


def main():
    probes=[Probe()]
    results={"hashes":[p.module.digest for p in probes],"number":[],"escape_roundtrip":[]}
    for line,expected in [(b"4\r\n",4),(b"  +42",42),(b"010",10),(b"-1",65535),
                          (b"65536",0),(b"123tail",123),(None,0xbeef)]:
        observed=[p.run("number",line) for p in probes]
        assert observed==[(int(line is not None),expected)]
        results["number"].append({"line":None if line is None else line.decode(),"observed":observed})
    for raw,escaped,decoded in [(b"Text",b"Text",b"Text"),(b"A<B",b"A<<B",b"A<B"),
                                (b"A\x01Z",b"A<*!>Z",b"A\x01Z"),
                                (b"\x81",b"</A>",b"\x81"),(b"\xe9",b"<\\i>",b"\xe9"),
                                (b"A\tB",b"A\tB",b"A")]:
        observations=[]
        for probe in probes:
            out=probe.run("encode",raw)
            status,back=probe.run("decode",out+b"\r\n")
            assert out==escaped and status==1 and back==decoded
            observations.append([out.hex(),status,back.hex()])
        results["escape_roundtrip"].append({"input_hex":raw.hex(),"observed":observations})
    print(json.dumps(results,indent=2))
    print("7 numeric/line-source cases and 6 encoder/decoder cases passed on English 3.1")


if __name__=="__main__":
    main()

"""Load segments and resolve calls of the pinned 3.1 editor for local CPU probes."""
import struct
import hashlib
from collections import defaultdict
from functools import cached_property
from inputs import checked_bytes
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16
from unicorn.x86_const import (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES,
                               UC_X86_REG_SS, UC_X86_REG_SP, UC_X86_REG_SI,
                               UC_X86_REG_DI, UC_X86_REG_IP, UC_X86_REG_BX)

DECODER = "cb0cdbba6997fe371e2c9930105b805d6279ad6918eb99f700fb6c071dfbf9e9"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def word(data, pos):
    return struct.unpack_from("<H", data, pos)[0]


def unpack_segment(loader, stored, alloc, *, with_tail=False):
    # OPLOAD's in-module, near-returning pure decoder. Independent code,
    # input, output and stack segments. The leading WORD is loader metadata.
    assert sha(loader[0x31:0x162]) == DECODER
    cpu = Uc(UC_ARCH_X86, UC_MODE_16)
    for base in (0x10000, 0x30000, 0x50000, 0x70000):
        cpu.mem_map(base, 0x10000)
    cpu.mem_write(0x10000, loader[:0x162])
    cpu.mem_write(0x30000, stored)
    cpu.mem_write(0x7ff00, b"\x00\x10")
    for reg, value in [(UC_X86_REG_CS, 0x1000), (UC_X86_REG_DS, 0x3000),
                       (UC_X86_REG_ES, 0x5000), (UC_X86_REG_SS, 0x7000),
                       (UC_X86_REG_SP, 0xff00), (UC_X86_REG_SI, 2)]:
        cpu.reg_write(reg, value)
    cpu.emu_start(0x10031, 0x11000, count=2000000)
    consumed = cpu.reg_read(UC_X86_REG_SI)
    size = cpu.reg_read(UC_X86_REG_DI)
    if (cpu.reg_read(UC_X86_REG_IP) != 0x1000 or cpu.reg_read(UC_X86_REG_SP) != 0xff02
            or not 2 < consumed <= len(stored) or not 0 < size <= alloc):
        raise ValueError(f"unexpected compressed stream boundary {consumed}, {size}, {alloc}")
    plain = bytes(cpu.mem_read(0x50000, size))
    return (plain, stored[consumed:]) if with_tail else plain


class Module:
    def __init__(self, path):
        self.data = d = checked_bytes(path)
        self.digest = sha(d)
        n = int.from_bytes(d[60:64], "little")
        if d[n:n+2] != b"NE":
            raise ValueError(f"not NE: {path.name}")
        self.segs, self.fixups, self.flags, self.tails = {}, {}, {}, {}
        self.decoded = []
        self.skipped = {}
        for i in range(1, word(d, n+28)+1):
            base, size, flags, alloc = struct.unpack_from("<4H", d, n+word(d,n+34)+8*(i-1))
            base <<= word(d,n+50)
            size = size or 65536
            self.flags[i] = flags
            stored = d[base:base+size] if base else b""
            if flags & 8:
                try:
                    count = word(stored,0)
                    stored, tail = unpack_segment(self.segs[1], stored, alloc or 65536, with_tail=True)
                    self.tails[i] = count, tail
                except (ValueError, AssertionError) as error:
                    self.skipped[i] = str(error)
                    continue
                self.decoded.append(i)
            elif base and flags & 0x100:
                end = base + size
                count = word(d, end)
                self.fixups[i] = d[end:end+2+count*8]
            self.segs[i] = stored
        self.code = {i:b for i,b in self.segs.items() if b and not self.flags[i] & 1}
        self.exports = defaultdict(set)
        entries = {}
        at = n+word(d,n+4)
        ordinal = 1
        while d[at]:
            count, typ = d[at:at+2]
            at += 2
            for _ in range(count):
                if typ == 255:
                    entries[ordinal] = d[at+3],word(d,at+4)
                    at += 6
                elif typ:
                    if typ != 254:
                        entries[ordinal] = typ,word(d,at+1)
                    at += 3
                ordinal += 1
        self.ordinals = entries
        self.imports = []
        self.import_names = n+word(d,n+42)
        for i in range(word(d,n+30)):
            at = self.import_names + word(d,n+word(d,n+40)+2*i)
            self.imports.append(d[at+1:at+1+d[at]].decode("latin1").upper())
        for at in (n+word(d,n+38), int.from_bytes(d[n+44:n+48], "little")):
            while at and d[at]:
                length = d[at]
                name = d[at+1:at+1+length].upper()
                ordinal = word(d, at+1+length)
                if ordinal in entries:
                    self.exports[entries[ordinal]].add(name)
                at += length+3


def chain(data, head, additive=False):
    seen = set()
    while head != 65535:
        assert head not in seen and head+2 <= len(data)
        seen.add(head)
        yield head
        if additive:
            break
        head = word(data,head)


class Linked(Module):
    @cached_property
    def links(self):
        # Each key is the address of the offset word of a FAR pointer or CALL.
        # Compact F0 groups fix only the selector word (the offset is inline).
        links = {}
        for s,(remaining,tail) in self.tails.items():
            pos = 0
            data = self.segs[s]
            while remaining:
                tag,n = tail[pos:pos+2]
                pos += 2
                assert 0 < n <= remaining
                remaining -= n
                if tag == 0xf0:
                    for _ in range(n):
                        target = tail[pos]
                        assert target in self.segs
                        for p in chain(data,word(tail,pos+1)):
                            if p>=2:
                                links[s,p-2] = (target,word(data,p-2))
                        pos += 3
                elif tag in (10,11):
                    lib = self.imports[word(tail,pos)-1]
                    pos += 2
                    for _ in range(n):
                        head,ordinal = word(tail,pos),word(tail,pos+2)
                        for p in chain(data,head):
                            links[s,p] = (lib,ordinal)
                        pos += 4
                elif tag == 31:  # x87 fixups, no callee
                    pos += 2+2*n
                else:
                    raise ValueError(f"unknown loader group {tag}")
            assert pos<=len(tail)
        for s,table in self.fixups.items():
            data = self.segs[s]
            for at in range(2,len(table),8):
                typ,flags = table[at:at+2]
                head,mod,target = (word(table,at+i) for i in (2,4,6))
                if typ not in (2,3) or flags&4:
                    continue
                source = flags&3
                if source==0:
                    dest = self.ordinals.get(target) if mod==255 else (mod,target)
                elif source==1:
                    dest = (self.imports[mod-1],target)
                else:
                    continue
                if dest is None:
                    continue
                for p in chain(data,head):
                    if typ==3:
                        links[s,p]=dest
                    elif p>=2 and source==0 and mod!=255:
                        links[s,p-2]=(mod,word(data,p-2))
        return links

    def callee(self,s,p):
        data=self.code[s]
        if data[p]==0x9a:
            return self.links.get((s,p+1))
        if data[p]==0xe8 and p+3<=len(data):
            return s,(p+3+int.from_bytes(data[p+1:p+3],"little",signed=True))&65535
        return None

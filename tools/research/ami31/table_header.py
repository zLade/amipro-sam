"""Exercise the original SAM table header helpers with synthetic segmented memory."""
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE
from unicorn.x86_const import (
    UC_X86_REG_AX, UC_X86_REG_BP, UC_X86_REG_CS, UC_X86_REG_DS,
    UC_X86_REG_EFLAGS, UC_X86_REG_IP, UC_X86_REG_SP, UC_X86_REG_SS,
)

from inputs import NE, input_path

SELECTORS = {1: 0x1000, 2: 0x2000, 3: 0x3000}
STACK, TEXT, TABLE = 0x4000, 0x5000, 0x6000
RETURN_IP, SP = 0xFF00, 0xE000
MODULE_HASHES = {
    "W4W33F.DLL": "a2f34efd5191ee1bd71e7410a689266f861932e1c6f734ff7a3c47f3dcd95759",
    "W4W33T.DLL": "0a1fd9f33120f16f2b96a5eb7716ee35d52ad2829fc1d610eb17302bd9c8eba1",
}


def words(*values):
    return struct.pack("<" + "H" * len(values), *values)


def machine(name):
    ne = NE(input_path(name))
    assert sha256(ne.data).hexdigest() == MODULE_HASHES[name]
    cpu = Uc(UC_ARCH_X86, UC_MODE_16)
    cpu.mem_map(0, 0x80000)
    for segment, (base, size, _) in ne.segments.items():
        cpu.mem_write(SELECTORS[segment] * 16, ne.data[base:base + size])
    for (segment, source), (kind, flags, target) in ne.fixups.items():
        if flags & 7 == 0 and kind in (2, 3):
            dest_segment, offset = ne.resolve_internal(*target)
            contents = words(SELECTORS[dest_segment]) if kind == 2 else words(
                offset, SELECTORS[dest_segment])
            cpu.mem_write(SELECTORS[segment] * 16 + source, contents)
    return cpu


def enter(cpu, address, args):
    for reg, value in ((UC_X86_REG_CS, SELECTORS[1]), (UC_X86_REG_DS, SELECTORS[3]),
                       (UC_X86_REG_SS, STACK), (UC_X86_REG_SP, SP),
                       (UC_X86_REG_BP, 0xD000), (UC_X86_REG_EFLAGS, 2)):
        cpu.reg_write(reg, value)
    cpu.mem_write(STACK * 16 + SP, words(RETURN_IP, SELECTORS[1], *args))
    cpu.emu_start(0x10000 + address, 0x10000 + RETURN_IP, count=100000)
    return cpu.reg_read(UC_X86_REG_IP)


def read_field(line, index):
    cpu = machine("W4W33F.DLL")
    cpu.mem_write(TEXT * 16 + 0x100, line + b"\0")
    assert enter(cpu, 0x978A, (index, 0x100, TEXT)) == RETURN_IP
    assert cpu.reg_read(UC_X86_REG_SP) == SP + 4  # caller cleans the arguments
    return cpu.reg_read(UC_X86_REG_AX)


def write_header(rows, columns, width):
    cpu = machine("W4W33T.DLL")
    cpu.mem_write(TABLE * 16 + 0x100, words(0, rows, columns, 0, width))
    cpu.mem_write(SELECTORS[3] * 16 + 0x42A, words(7))
    output = bytearray()

    def observe(machine, address, size, _):
        if address == 0x17D1A:
            machine.emu_stop()
        elif address == 0x2013A:
            # Substitute only the byte-output boundary, before its prologue.
            sp = machine.reg_read(UC_X86_REG_SP)
            ip, cs, value, stream = struct.unpack(
                "<4H", machine.mem_read(STACK * 16 + sp, 8))
            assert stream == 7
            output.append(value & 0xFF)
            machine.reg_write(UC_X86_REG_AX, value)
            machine.reg_write(UC_X86_REG_SP, sp + 4)
            machine.reg_write(UC_X86_REG_CS, cs)
            machine.reg_write(UC_X86_REG_IP, ip)
        elif not 0x10000 <= address < 0x20000:
            raise AssertionError(f"Unexpected call at {address:#x}")

    cpu.hook_add(UC_HOOK_CODE, observe)
    assert enter(cpu, 0x7C30, (0x100, TABLE)) == 0x7D1A
    return bytes(output)


if __name__ == "__main__":
    header = write_header(3, 2, 1440)
    assert header == b"\t[tbl]\r\n\t\t3 2 286 86 1440 86 1\r\n\t\t[h]\r\n", header
    assert write_header(2, 3, 720) == header.replace(b"3 2 286 86 1440", b"2 3 286 86 720")
    assert b"\t\t65535 2 286 86 32768 86 1\r\n" in write_header(0xFFFF, 2, 0x8000)
    line = header.splitlines()[1].lstrip(b"\t")
    inputs = [(line, (3, 2, 286, 86, 1440, 86, 1, 0)),
              (b"3  2", (3, 2, 2, 0)),
              (b"3\t2", (3, 0)),
              (b"-1 +65537 32768", (65535, 1, 32768, 0))]
    results = []
    for data, expected in inputs:
        observed = tuple(read_field(data, i) for i in range(len(expected)))
        assert observed == expected, (data, observed)
        results.append({"line": data.decode("ascii"), "AX": observed})
    print(json.dumps({"header": header.decode("ascii"), "reads": results}, indent=2))

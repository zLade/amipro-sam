"""Execute original ASCII.FLT instructions with bounded, synthetic Win16/DOS I/O."""
from pathlib import Path
import hashlib
import json
import struct
import sys
import traceback

import unicorn
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn import x86_const as x86

from inputs import NE, input_path

CODE, START, DATA, SHARED, OS, STOP = 0x1000, 0x2000, 0x3000, 0x5000, 0xF000, 0x3000
SELECTORS = {1: CODE, 2: START, 3: DATA}
HANDLE, FILE, SHARED_OFFSET, SP = 0x1234, 5, 0x1000, 0xF000
EXPECTED_HASH = "acb46d2a09633694f25d1d64b8dcab7f1b9badab3db0f2c0423bb664a3465f48"
REGISTERS = {s: getattr(x86, f"UC_X86_REG_{s}") for s in
             ("AX", "BX", "CX", "DX", "SI", "DI", "BP", "SP", "IP", "CS", "DS", "SS", "ES", "EFLAGS")}
CALLEE_BYTES = {
    "KERNEL": {1: 2, 4: 6, 5: 4, 7: 2, 18: 2, 19: 2, 24: 2, 51: 6, 52: 4, 74: 10, 115: 4, 137: 6},
    "USER": {87: 12, 88: 4, 97: 6, 98: 4, 471: 8},
    "KEYBOARD": {5: 8, 6: 8},
}


def linear(segment, offset):
    return (segment << 4) + (offset & 0xFFFF)


def words(*values):
    return struct.pack("<" + "H" * len(values), *values)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


class UnknownBoundary(Exception):
    pass


class Machine:
    def __init__(self, binary, source=None, *, output_exists=False, text_flags=0):
        self.cpu = Uc(UC_ARCH_X86, UC_MODE_16)
        self.cpu.mem_map(0, 0x100000)
        self.binary = binary
        self.input = source
        self.output = bytearray()
        self.output_exists = output_exists
        self.closed = False
        self.opened = False
        self.position = 0
        self.lock_depth = 0
        self.events = []
        self.fail_write = False
        self.fail_close = False
        self.fail_read = False
        self.fail_create = False
        self.unsupported = None
        self.exec_count = 0
        self.trampolines = {}
        self.relocations = {"internal_selector": 0, "import_far_pointer": 0}
        for index, selector in SELECTORS.items():
            start, size, flags = binary.segments[index]
            self.cpu.mem_write(linear(selector, 0), binary.data[start:start + size])
        self.put(DATA, STOP, b"\x90")
        self.patch_relocations()
        self.put(SHARED, 0x0300, b"memory.txt\0")
        self.word_write(SHARED, 0x0320, 0x1111)
        self.word_write(SHARED, 0x0322, 0)
        self.put(DATA, 0x93 + FILE, bytes([text_flags]))
        self.cpu.hook_add(UC_HOOK_CODE, self.observe)
        self.cpu.hook_add(UC_HOOK_INTR, self.interrupt)

    def reg(self, name):
        return self.cpu.reg_read(REGISTERS[name])

    def set(self, name, value):
        self.cpu.reg_write(REGISTERS[name], value)

    def get(self, sel, off, size):
        return bytes(self.cpu.mem_read(linear(sel, off), size))

    def put(self, sel, off, data):
        self.cpu.mem_write(linear(sel, off), data)

    def word(self, sel, off):
        return struct.unpack("<H", self.get(sel, off, 2))[0]

    def word_write(self, sel, off, value):
        self.put(sel, off, words(value))

    def dg(self, off):
        return self.word(DATA, off)

    def set_dg(self, off, value):
        self.word_write(DATA, off, value)

    def load_shared(self, payload):
        self.put(SHARED, SHARED_OFFSET, payload)

    def option_record(self, flags, record_size=3):
        self.load_shared(bytes((1, record_size)) + words(flags) + b"\0")

    def open_import(self):
        # Far Pascal stack words are in right-to-left order after return CS.
        return self.export(1, HANDLE, 0x0320, SHARED, 0x0300, SHARED)

    def open_export(self):
        return self.export(4, HANDLE, 0x0320, SHARED, 0x0300, SHARED, 0x0322, SHARED)

    def process(self, tokens, kind=0):
        self.load_shared(tokens + b"\0")
        return self.export(5, len(tokens), kind)

    def patch_relocations(self):
        addresses = {}
        for (seg, off), (source_type, flags, target) in sorted(self.binary.fixups.items()):
            selector = SELECTORS[seg]
            if (source_type, flags) == (2, 0):
                segment, _ = self.binary.resolve_internal(*target)
                self.word_write(selector, off, SELECTORS[segment])
                self.relocations["internal_selector"] += 1
            elif (source_type, flags) == (3, 1):
                module = self.binary.modules[target[0] - 1]
                ordinal = target[1]
                api = (module, ordinal)
                if api not in addresses:
                    slot = 0x0100 + 8 * len(addresses)
                    addresses[api] = slot
                    self.trampolines[slot] = api
                    self.put(OS, slot, b"\xca" + words(CALLEE_BYTES[module][ordinal]))
                self.put(selector, off, words(addresses[api], OS))
                self.relocations["import_far_pointer"] += 1
            else:
                raise UnknownBoundary(f"Unsupported fixup {(seg, off, source_type, flags, target)}")
        assert self.relocations == {"internal_selector": 3, "import_far_pointer": 44}

    def observe(self, cpu, address, size, data):
        self.exec_count += 1
        cs, ip = self.reg("CS"), self.reg("IP")
        if cs == OS and ip in self.trampolines:
            self.service(*self.trampolines[ip])
        elif cs == DATA and ip == STOP:
            self.cpu.emu_stop()
        elif (cs, ip) in ((CODE, self.binary.segments[1][1]), (START, self.binary.segments[2][1])):
            raise UnknownBoundary(f"Reached one-past-end instruction {cs:04x}:{ip:04x}")
        elif not any(cs == SELECTORS[i] and ip < self.binary.segments[i][1] for i in (1, 2)):
            raise UnknownBoundary(f"Execution escaped mapped native code at {cs:04x}:{ip:04x}")

    def argument(self, index):
        return self.word(self.reg("SS"), self.reg("SP") + 4 + 2 * index)

    def service(self, module, ordinal):
        a = self.argument
        if (module, ordinal) in (("KERNEL", 18), ("KERNEL", 19)):
            assert a(0) == HANDLE, (module, ordinal, a(0))
            if ordinal == 18:
                self.lock_depth += 1
                self.set("AX", SHARED_OFFSET)
                self.set("DX", SHARED)
            else:
                assert self.lock_depth > 0
                self.lock_depth -= 1
                self.set("AX", 0)
            self.events.append(["global_lock" if ordinal == 18 else "global_unlock", HANDLE])
        elif (module, ordinal) == ("KERNEL", 74):
            flags = a(0)
            assert a(2) == DATA and a(1) == 0x01B2 and (a(4), a(3)) == (SHARED, 0x0300)
            if flags == 0:
                result = FILE if self.input is not None else 0xFFFF
            elif flags == 0x4000:
                result = FILE if self.output_exists else 0xFFFF
            elif flags == 0x1000:
                result = 0xFFFF if self.fail_create else FILE
                if result != 0xFFFF:
                    self.output.clear()
            else:
                raise UnknownBoundary(f"OpenFile flags {flags:04x}")
            if result == FILE:
                self.opened = True
                self.closed = False
                self.position = 0
            self.events.append(["open", flags, result])
            self.set("AX", result)
        elif (module, ordinal) == ("KERNEL", 4):
            self.events.append(["local_init", a(2), a(1), a(0)])
            self.set("AX", 1)
        elif (module, ordinal) == ("KERNEL", 24):
            assert a(0) == 0xFFFF
            self.events.append(["unlock_segment", a(0)])
            self.set("AX", DATA)
        else:
            # Unexpected APIs, including live codepage conversion and modal
            # callbacks, are explicitly inconclusive rather than no-op stubs.
            raise UnknownBoundary(f"Unmodeled Win16 API {module}.{ordinal}")

    def dos_result(self, ax, *, carry=False, dx=None):
        self.set("AX", ax)
        self.set("EFLAGS", (self.reg("EFLAGS") & ~1) | int(carry))
        if dx is not None:
            self.set("DX", dx)

    def interrupt(self, cpu, vector, data):
        if vector != 0x21:
            raise UnknownBoundary(f"Unmodeled interrupt INT {vector:02x}")
        ax, bx, cx, dx = (self.reg(name) for name in ("AX", "BX", "CX", "DX"))
        ah = ax >> 8
        if bx != FILE or not self.opened or self.closed:
            raise UnknownBoundary(f"DOS {ah:02x} for unmodeled handle state BX={bx:04x}")
        if ah == 0x3F:
            if self.fail_read:
                self.events.append(["read_error", self.position, cx, 5])
                self.dos_result(5, carry=True)
                return
            assert self.input is not None
            chunk = self.input[self.position:self.position + cx]
            self.events.append(["read", self.position, cx, len(chunk)])
            self.put(self.reg("DS"), dx, chunk)
            self.position += len(chunk)
            self.dos_result(len(chunk))
        elif ah == 0x40:
            if self.fail_write:
                self.events.append(["write_error", cx, 5])
                self.dos_result(5, carry=True)
                return
            payload = self.get(self.reg("DS"), dx, cx)
            self.events.append(["write", cx, digest(payload)])
            self.output.extend(payload)
            self.dos_result(cx)
        elif ah == 0x42:
            origin = ax & 0xFF
            displacement = (cx << 16) | dx
            if cx & 0x8000:
                displacement -= 1 << 32
            if origin > 2:
                raise UnknownBoundary(f"Unmodeled DOS seek origin {origin}")
            new_position = (0, self.position, len(self.input or b""))[origin] + displacement
            if new_position < 0:
                self.dos_result(1, carry=True)
                return
            self.position = new_position
            self.events.append(["seek", origin, displacement, new_position])
            self.dos_result(new_position & 0xFFFF, dx=new_position >> 16)
        elif ax == 0x4400:
            self.events.append(["ioctl_input_status", bx])
            self.dos_result(0, dx=0)
        elif ah == 0x3E:
            self.closed = not self.fail_close
            self.events.append(["close_error", 6] if self.fail_close else ["close"])
            self.dos_result(6 if self.fail_close else 0, carry=self.fail_close)
        else:
            raise UnknownBoundary(f"Unmodeled DOS service AX={ax:04x}")

    def export(self, ordinal, *args):
        entry = self.binary.entries[ordinal]
        return self.call(SELECTORS[entry["segment"]], entry["offset"], args=args)

    def call(self, cs, ip, *, args=(), near=False, **registers):
        defaults = {"AX": 0, "BX": 0, "CX": 0, "DX": 0, "SI": 0, "DI": 0,
                    "BP": 0x5554, "SP": SP, "CS": cs, "DS": DATA, "ES": DATA,
                    "SS": DATA, "EFLAGS": 2}
        for name, value in (defaults | registers).items():
            self.set(name, value)
        if near:
            return_pointer = (0xFF00,)
            self.put(cs, 0xFF00, b"\x90")
            stop = linear(cs, 0xFF00)
        else:
            return_pointer = (STOP, DATA)
            stop = linear(DATA, STOP)
        self.put(DATA, SP, words(*return_pointer, *args))
        self.cpu.emu_start(linear(cs, ip), stop, timeout=1_000_000, count=250_000)
        if linear(self.reg("CS"), self.reg("IP")) != stop:
            raise UnknownBoundary(f"Timeout or instruction budget at {self.reg('CS'):04x}:{self.reg('IP'):04x}")
        expected_sp = SP + 2 * len(return_pointer) + (0 if near else 2 * len(args))
        assert self.reg("SP") == expected_sp, (self.reg("SP"), expected_sp)
        return self.reg("AX")

def token_output(machine):
    payload = machine.get(SHARED, SHARED_OFFSET, 0x801)
    assert b"\0" in payload
    return payload.split(b"\0", 1)[0]


def expect_tokens(machine, expected, status=1):
    assert machine.export(2) == status
    tokens = token_output(machine)
    assert tokens == expected, (len(tokens), tokens[:30], tokens[-30:])
    return {"AX": status, "length": len(tokens), "sha256": digest(tokens),
            "bytes_hex": tokens.hex() if len(tokens) <= 32 else None}


def expect_output(machine, expected):
    assert bytes(machine.output) == expected
    return {"length": len(expected), "sha256": digest(machine.output),
            "bytes_hex": bytes(machine.output).hex() if len(expected) <= 32 else None}


def startup_mz_dos(machine):
    binary = machine.binary
    image = binary.data
    assert image[:2] == b"MZ"
    page_tail, pages, relocations, header_paragraphs = struct.unpack_from("<4H", image, 2)
    module_start = header_paragraphs * 16
    module_end = (pages - 1) * 512 + (page_tail or 512)
    ss, sp = struct.unpack_from("<2H", image, 0x0E)
    ip, cs = struct.unpack_from("<2H", image, 0x14)
    assert (module_start, module_end, relocations, cs, ip) == (0x40, 0xA2, 0, 0, 0)
    cpu = Uc(UC_ARCH_X86, UC_MODE_16)
    cpu.mem_map(0, 0x20000)
    cpu.mem_write(linear(CODE, 0), image[module_start:module_end])
    for name, value in {"CS": CODE + cs, "SS": CODE + ss, "SP": sp,
                        "DS": CODE - 0x10, "ES": CODE - 0x10}.items():
        cpu.reg_write(REGISTERS[name], value)
    banner = None
    exit_code = None

    def instruction(cpu, address, size, _):
        machine.exec_count += 1
        loaded_offset = address - linear(CODE, 0)
        if not (loaded_offset == 0 or 0x56 <= loaded_offset < 0x62):
            raise UnknownBoundary(f"Execution escaped DOS stub code at load offset {loaded_offset:04x}")

    def dos(cpu, vector, _):
        nonlocal banner, exit_code
        ax = cpu.reg_read(REGISTERS["AX"])
        if (vector, ax >> 8) == (0x21, 0x09):
            pointer = linear(cpu.reg_read(REGISTERS["DS"]), cpu.reg_read(REGISTERS["DX"]))
            assert pointer == linear(CODE, 3)
            string = bytes(cpu.mem_read(pointer, 0x56 - 3))
            banner, marker, _ = string.partition(b"$")
            assert marker == b"$"
            machine.events.append(["dos_print_09", banner.hex()])
        elif (vector, ax >> 8) == (0x21, 0x4C):
            exit_code = ax & 0xFF
            machine.events.append(["dos_exit_4c", exit_code])
            cpu.emu_stop()
        else:
            raise UnknownBoundary(f"DOS stub unexpected interrupt {vector:02x} AX={ax:04x}")

    cpu.hook_add(UC_HOOK_CODE, instruction)
    cpu.hook_add(UC_HOOK_INTR, dos)
    cpu.emu_start(linear(CODE + cs, ip), linear(CODE, 0x62), timeout=1_000_000, count=64)
    if exit_code is None:
        raise UnknownBoundary("DOS stub did not reach the DOS exit boundary")
    assert banner == b"This program requires Microsoft Windows.\r\n" and exit_code == 1
    return {"stdout": banner.decode("ascii"), "exit_code": exit_code,
            "loaded_file_range": [module_start, module_end], "mz_relocations": relocations}


def startup(machine):
    for heap in (0, 0x100):
        assert machine.call(START, 0, DI=0x5555, CX=heap, ES=SHARED, SI=0x0300) == 1
        assert machine.dg(0x0C74) == 0x5555
    assert machine.events == [["local_init", DATA, 0, 0x100], ["unlock_segment", 0xFFFF]]
    return {"heap_sizes": [0, 0x100], "AX": 1, "instance": machine.dg(0x0C74)}


def import_text(machine):
    machine.option_record(0x11)  # no dialog, ANSI
    assert machine.open_import() == 0 and machine.dg(0x0C54) == 2
    data = expect_tokens(machine, b"A\x02B\t\xe9")
    eof = expect_tokens(machine, b"", status=3)
    assert machine.export(3) == 0 and machine.closed
    return {"get": data, "eof": eof, "close": 0}


def import_line_fold(machine):
    machine.option_record(0x13, record_size=2)  # accepted alternate size byte
    assert machine.open_import() == 0
    assert machine.dg(0x0C5A) == 1 and machine.dg(0x0C54) == 2
    data = expect_tokens(machine, b"hyphen A\x02B")
    assert machine.export(3) == 0 and machine.closed
    return {"get": data, "option_record_hex": "0102130000"}


def import_control_ratio(machine):
    assert machine.open_import() == 2
    assert [event[0] for event in machine.events] == ["open", "read"]
    return {"open": 2}


def import_absent(machine):
    assert machine.open_import() == 3
    assert machine.events == [["open", 0, 0xFFFF]]
    return {"open": 3}


def import_read_error(machine):
    machine.fail_read = True
    assert machine.open_import() == 4
    assert machine.dg(0x84) == 9
    assert machine.get(DATA, 0x8F, 1) == b"\x05"
    return {"open": 4, "mapped_error": machine.dg(0x84), "raw_error": 5}


def import_text_dos(machine):
    machine.option_record(0x11)
    assert machine.open_import() == 0
    data = expect_tokens(machine, b"AB")
    assert machine.get(DATA, 0x93 + FILE, 1) == b"\x82"
    assert machine.export(3) == 0 and machine.closed
    return {"get": data, "handle_flags": 0x82}


def import_dos_cr_peek(machine):
    machine.option_record(0x11)
    assert machine.open_import() == 0
    # Initial 512-byte probe ends on CR with an LF in the next DOS byte.
    assert ["read", 512, 1, 1] in machine.events
    assert ["seek", 1, -1, 512] in machine.events
    data = expect_tokens(machine, b"A" * 511 + b"B")
    assert machine.export(3) == 0 and machine.closed
    return {"get": data}


def import_marker_boundary(machine):
    machine.option_record(0x33)
    assert machine.open_import() == 0
    first = expect_tokens(machine, b"-" * 2024 + b"<" + b"A" * 13)
    assert machine.dg(0x0C6A) == 1 and machine.dg(0x0C4A) == 0x07F6
    second = expect_tokens(machine, b"\x13")
    assert machine.dg(0x0C6A) == 0
    patched = machine.get(SHARED, SHARED_OFFSET + 2024, 1)
    assert patched == b"\x13"
    assert machine.export(3) == 0 and machine.closed
    return {"first": first, "second": second, "first_marker_rewritten_hex": patched.hex(),
            "stack_fixture": "Same SS:SP and no erasure of native stack words across calls."}


def export_text(machine):
    machine.option_record(0x11)
    assert machine.open_export() == 0
    assert machine.word(SHARED, 0x0322) == 0x4D06
    assert machine.process(b"Hi\x02\xe9\x11") == 0
    assert machine.export(6) == 0 and machine.closed
    return {"output": expect_output(machine, b"Hi\r\n\xe91\x1a")}


def export_empty(machine):
    machine.option_record(0x11)
    assert machine.open_export() == 0
    assert machine.export(6) == 0 and machine.closed
    return {"output": expect_output(machine, b"\x1a")}


def export_existing(machine):
    machine.option_record(0x11)
    assert machine.open_export() == 5
    assert ["open", 0x4000, FILE] in machine.events
    assert not any(e[0] == "open" and e[1] == 0x1000 for e in machine.events)
    return {"open": 5}


def export_create_failed(machine):
    machine.option_record(0x11)
    machine.fail_create = True
    assert machine.open_export() == 3
    assert ["open", 0x1000, 0xFFFF] in machine.events
    return {"open": 3}


def export_write_and_close_errors(machine):
    machine.option_record(0x11)
    assert machine.open_export() == 0
    machine.fail_write = machine.fail_close = True
    assert machine.process(b"A") == 0
    assert machine.export(6) == 0
    assert machine.events[-2:] == [["write_error", 2, 5], ["close_error", 6]]
    assert machine.get(DATA, 0x8F, 1) == b"\x06" and not machine.closed
    return {"close": 0, "output": expect_output(machine, b""), "final_raw_dos_error": 6}


def export_near_block_boundary(machine):
    machine.option_record(0x11)
    assert machine.open_export() == 0
    assert machine.process(b"x" * 2047) == 0
    assert not any(event[0] == "write" for event in machine.events)
    assert machine.export(6) == 0 and machine.closed
    writes = [e for e in machine.events if e[0] == "write"]
    assert len(writes) == 1 and writes[0][1] == 2048
    return {"output": expect_output(machine, b"x" * 2047 + b"\x1a"),
            "DOS_writes": [e[1] for e in writes]}


def export_close_leaves_line_cache(machine):
    machine.option_record(0x13)
    assert machine.open_export() == 0
    assert machine.process(b"buffered") == 0
    assert machine.get(DATA, 0x0C58, 1) == b"\x08"
    assert machine.export(6) == 0 and machine.closed
    assert machine.get(DATA, 0x0C58, 1) == b"\x08"
    return {"output": expect_output(machine, b"\x1a"), "line_cache_count_after_close": 8}


def main():
    binary = NE(input_path("ASCII.FLT"))
    module_hash = digest(binary.data)
    assert module_hash == EXPECTED_HASH
    cases = [
        (startup_mz_dos, {}),
        (startup, {}),
        (import_text, {"source": b"A\r\nB\t\xe9"}),
        (import_line_fold, {"source": b"hy-\r\nphen A\r\n\r\nB"}),
        (import_control_ratio, {"source": b"\x00" * 22 + b"A"}),
        (import_absent, {}),
        (import_read_error, {"source": b"text"}),
        (import_text_dos, {"source": b"A\r\nB\x1aC", "text_flags": 0x80}),
        (import_dos_cr_peek, {"source": b"A" * 511 + b"\r\nB", "text_flags": 0x80}),
        (import_marker_boundary, {"source": b"-" * 2024 + b"<" + b"A" * 13 + b">"}),
        (export_text, {}),
        (export_empty, {}),
        (export_existing, {"output_exists": True}),
        (export_create_failed, {}),
        (export_write_and_close_errors, {}),
        (export_near_block_boundary, {}),
        (export_close_leaves_line_cache, {}),
    ]
    results = []
    for case, options in cases:
        machine = Machine(binary, **options)
        result = {"case": case.__name__, "status": "pass"}
        try:
            result["observations"] = case(machine)
            assert machine.lock_depth == 0
        except (UnknownBoundary, UcError) as error:
            result.update(status="unknown", reason=str(error))
        except AssertionError as error:
            location = traceback.extract_tb(error.__traceback__)[-1]
            result.update(status="failed", reason=str(error) or f"{location.name}:{location.lineno}")
        result.update(instructions=machine.exec_count, os_events=machine.events)
        results.append(result)
        print(f"{case.__name__}: {result['status']}" +
              (f" ({result['reason']})" if "reason" in result else ""))
    totals = {status: sum(case["status"] == status for case in results)
              for status in ("pass", "failed", "unknown")}
    evidence = {
        "module_sha256": module_hash, "engine": f"Unicorn {unicorn.__version__} x86-16",
        "relocations": machine.relocations, "counts": totals, "cases": results,
        "limits": [
            "All module instructions are original aside from the 47 NE relocations in Win16 cases. The DOS MZ case loads only the separately declared unrelocated MZ load image into its own CPU. No local routine is hooked.",
            "Win16/DOS services, segment mapping, handle memory, file contents and file errors are synthetic. No Win3 runtime, VM, or host/guest file I/O by the target.",
            "Option records use the canonical 01 03 flagsLo flagsHi 00 shape except import_line_fold, which checks acceptance of size byte 02.",
            "The executable uses mapped real-mode-style segment arithmetic. The Win16 protected-mode loader, codepage mappings and modal dialog behavior were outside these cases.",
            "Unexpected OS calls, emulator errors and instruction/time budget exhaustion report unknown. Test assertions report failed."
        ]
    }
    print(json.dumps(evidence["counts"]))
    return int(totals["pass"] != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())

"""Run original EPS.FLT export instructions with bounded in-memory KERNEL calls."""
import struct
import sys
from pathlib import Path

from inputs import input_path
from ascii_filter import (CODE, DATA, OS, SHARED, STOP, Machine, NE,
                             Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE,
                             UnknownBoundary, digest, linear, words)

STACK_BYTES = {4: 6, 81: 2, 82: 8, 83: 6, 84: 8, 85: 6, 86: 8, 88: 8, 115: 4}
SOURCE, PREVIEW, CONFIG, RESULT = 0x300, 0x380, 0x400, 0x480
SOURCE_HANDLE, PREVIEW_HANDLE = 5, 6
EXPECTED_HASH = "1eb5d35d2de36a0c9454c6ab750d7b873d76522409c538fbdd2f1c02d376c844"


class EpsMachine(Machine):
    def __init__(self, binary, source, *, fail_read=None, fail_write=False,
                 fail_local_init=False):
        self.cpu = Uc(UC_ARCH_X86, UC_MODE_16)
        self.cpu.mem_map(0, 0x100000)
        self.binary = binary
        self.input = source
        self.position = 0
        self.output = bytearray()
        self.events = []
        self.trampolines = {}
        self.exec_count = 0
        self.fail_read = fail_read
        self.read_count = 0
        self.fail_write = fail_write
        self.fail_local_init = fail_local_init
        for segment, selector in ((1, CODE), (2, DATA)):
            start, size, _ = binary.segments[segment]
            self.put(selector, 0, binary.data[start:start + size])

        for (segment, offset), (kind, flags, target) in sorted(binary.fixups.items()):
            assert segment == 1 and kind == 3
            if flags == 0:
                logical_segment, target_offset = binary.resolve_internal(*target)
                assert logical_segment == 1 and target_offset == 0x10
                self.put(CODE, offset, words(target_offset, CODE))
            elif flags == 1:
                module, ordinal = target
                assert binary.modules[module - 1] == "KERNEL"
                stub = 0x100 + 8 * ordinal
                self.put(OS, stub, b"\xca" + words(STACK_BYTES[ordinal]))
                self.put(CODE, offset, words(stub, OS))
                self.trampolines[stub] = ordinal
            else:
                raise UnknownBoundary(f"Unhandled original relocation {flags}")
        self.put(SHARED, SOURCE, b"memory.eps\0")
        self.put(SHARED, PREVIEW, b"preview.tmp\0")
        self.put(SHARED, RESULT, b"\xa5" * 16)
        self.put(DATA, STOP, b"\x90")
        self.cpu.hook_add(UC_HOOK_CODE, self.observe)

    def observe(self, cpu, address, size, data):
        self.exec_count += 1
        cs, ip = self.reg("CS"), self.reg("IP")
        if cs == OS and ip in self.trampolines:
            self.service(self.trampolines[ip])
        elif cs == DATA and ip == STOP:
            self.cpu.emu_stop()
        elif cs != CODE or ip >= self.binary.segments[1][1]:
            raise UnknownBoundary(f"Execution escaped EPS code at {cs:04x}:{ip:04x}")

    def service(self, ordinal):
        a = self.argument
        if ordinal == 4:
            assert a(2) == DATA and a(1) == 0
            self.events.append(["local_init", a(0)])
            self.set("AX", int(not self.fail_local_init))
        elif ordinal in (85, 83):
            expected = (SOURCE if ordinal == 85 else PREVIEW, SHARED)
            assert (a(1), a(2)) == expected and a(0) == 0
            self.events.append(["open" if ordinal == 85 else "create"])
            self.set("AX", (SOURCE_HANDLE if self.input is not None else 0xffff)
                     if ordinal == 85 else PREVIEW_HANDLE)
        elif ordinal == 81:
            assert a(0) in (SOURCE_HANDLE, PREVIEW_HANDLE)
            self.events.append(["close", a(0)])
            self.set("AX", 0)
        elif ordinal == 82:
            assert a(3) == SOURCE_HANDLE
            self.read_count += 1
            requested = a(0)
            self.events.append(["read", requested])
            if self.read_count == self.fail_read:
                self.set("AX", 0xffff)
                return
            data = self.input[self.position:self.position + requested]
            self.put(a(2), a(1), data)
            self.position += len(data)
            self.set("AX", len(data))
        elif ordinal == 86:
            assert a(3) == PREVIEW_HANDLE, (tuple(a(i) for i in range(4)), self.events)
            requested = a(0)
            self.events.append(["write", requested])
            if self.fail_write:
                self.set("AX", 0xffff)
                return
            self.output.extend(self.get(a(2), a(1), requested))
            self.set("AX", requested)
        elif ordinal == 84:
            assert a(3) == SOURCE_HANDLE and a(0) in (0, 1, 2)
            displacement = struct.unpack("<i", words(a(1), a(2)))[0]
            position = (0, self.position, len(self.input))[a(0)] + displacement
            self.events.append(["seek", a(0), displacement])
            if position < 0:
                self.set("AX", 0xffff)
                self.set("DX", 0xffff)
            else:
                self.position = position
                self.set("AX", position & 0xffff)
                self.set("DX", position >> 16)
        elif ordinal == 88:
            src, dst = (a(1), a(0)), (a(3), a(2))
            sample = self.get(*src, 32)
            size = sample.index(0) + 1
            self.put(*dst, sample[:size])
            self.set("AX", dst[1])
            self.set("DX", dst[0])
        else:
            raise UnknownBoundary(f"KERNEL ordinal {ordinal} has no synthetic implementation")

    def parse(self):
        return self.export(1, RESULT, SHARED, CONFIG, SHARED, PREVIEW, SHARED, SOURCE, SHARED)

    def result(self):
        return struct.unpack("<4h2I", self.get(SHARED, RESULT, 16))


def wrap_eps(postscript, wmf=b"", tiff=b""):
    start = 32
    preview = start + len(postscript)
    header = struct.pack("<4s6IH", b"\xc5\xd0\xd3\xc6", start, len(postscript),
                         preview if wmf else 0, len(wmf),
                         preview + len(wmf) if tiff else 0, len(tiff), 0xffff)
    return header.ljust(start, b"\0") + postscript + wmf + tiff


def validate(binary):
    plain = b"%!PS-Adobe-3.0 EPSF-3.0\r\n%%BoundingBox: 10 20 100 200\r\n%%EOF\r\n"
    fractional = plain.replace(b"10 20 100 200", b"-10.5 +20.75 100.9 200.1")
    no_box = b"%!PS-Adobe-3.0 EPSF-3.0\r\n%%EOF\r\n"
    at_end = (plain.split(b"10 20")[0] + b"(atend)\r\n" + b"\n" * 2600
              + b"%%Trailer\r\n%%BoundingBox: 10 20 100 200\r\n%%EOF\r\n")
    cases = []
    for name, payload, options, expected, box, preview, closes in [
        ("plain-postscript", plain, {}, 0, (10, 20, 100, 200, 0, len(plain)), b"", [5]),
        ("fractional-bounding-box", fractional, {}, 0,
         (-10, 20, 100, 200, 0, len(fractional)), b"", [5]),
        ("adobe-without-bounding-box", no_box, {}, 0,
         (0, 0, 0, 0, 0, len(no_box)), b"", [5]),
        ("bounding-box-at-end", at_end, {}, 0,
         (10, 20, 100, 200, 0, len(at_end)), b"", [5]),
        ("wmf-preview", wrap_eps(plain, b"W" * 2050), {}, 0x11,
         (10, 20, 100, 200, 32, len(plain)), b"W" * 2050, [5, 6]),
        ("tiff-priority-over-wmf", wrap_eps(plain, b"WMF", b"TIFF"), {}, 0x10,
         (10, 20, 100, 200, 32, len(plain)), b"TIFF", [5, 6]),
        ("missing-source", None, {}, 3, None, b"", []),
        ("initial-read-error", plain, {"fail_read": 1}, 4, None, b"", [5, 5]),
        ("invalid-format", b"No EPS here.\n" * 5, {}, 2, None, b"", [5]),
        ("preview-write-error", wrap_eps(plain, tiff=b"TIFF"), {"fail_write": True},
         6, (10, 20, 100, 200, 32, len(plain)), b"", [5, 6]),
    ]:
        machine = EpsMachine(binary, payload, **options)
        status = machine.parse()
        assert status == expected, (name, status, expected, machine.result(), machine.events)
        if box is not None:
            assert machine.result() == box, (name, machine.result(), box, machine.events)
        assert machine.output == preview, (name, machine.events)
        machine.export(2)
        assert [event[1] for event in machine.events if event[0] == "close"] == closes
        cases.append({"name": name, "AX": status, "result": list(machine.result()),
                      "preview_size": len(preview), "preview_sha256": digest(preview),
                      "KERNEL_events": machine.events, "executed_instructions": machine.exec_count})
    for heap, reject in ((0, False), (0x180, False), (0x180, True)):
        machine = EpsMachine(binary, None, fail_local_init=reject)
        initial_di = 0x2468
        status = machine.call(CODE, 0x06F6, CX=heap, DI=initial_di)
        assert status == int(not reject)
        assert machine.dg(0xe0) == (0 if reject else DATA)
        assert machine.events == ([["local_init", heap]] if heap else [])
        cases.append({"name": f"startup-direct-relocation-heap-{heap:04x}-reject-{reject}",
                      "AX": status, "DS_E0": machine.dg(0xe0), "input_DI": initial_di,
                      "KERNEL_events": machine.events, "executed_instructions": machine.exec_count})
    return cases


if __name__ == "__main__":
    import json

    binary = NE(input_path("EPS.FLT"))
    assert digest(binary.data) == EXPECTED_HASH
    print(json.dumps(validate(binary), indent=2))

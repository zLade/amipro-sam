from pathlib import Path
import struct
import sys
from hashlib import sha256
from capstone import Cs, CS_ARCH_X86, CS_MODE_16


def input_path(name):
    if len(sys.argv) != 2 or not __debug__:
        raise SystemExit("Run with Python assertions enabled and the extracted 3.1 directory as the sole argument.")
    return Path(sys.argv[1]) / name


def checked_bytes(path):
    data = Path(path).read_bytes()
    if sha256(data).hexdigest() != EXPECTED.get(Path(path).name.upper()):
        raise ValueError("Input does not match the English Ami Pro 3.1 manifest")
    return data


class NE:
    def __init__(self, path):
        self.data = checked_bytes(path)
        self.header = self.u32(60)
        n = self.header
        assert self.data[n:n + 2] == b'NE'
        self.segments = {}
        self.minimum_sizes = {}
        self.fixups = {}
        shift = self.u16(n + 50)
        for segment in range(1, self.u16(n + 28) + 1):
            entry = n + self.u16(n + 34) + (segment - 1) * 8
            base = self.u16(entry) << shift
            size = self.u16(entry + 2) or 65536
            flags = self.u16(entry + 4)
            self.segments[segment] = (base, size, flags)
            self.minimum_sizes[segment] = self.u16(entry + 6) or 65536
            if not base or not flags & 0x100:
                continue
            table = base + size
            for i in range(self.u16(table)):
                record = table + 2 + i * 8
                kind, flags = self.data[record:record + 2]
                source = self.u16(record + 2)
                target = (self.u16(record + 4), self.u16(record + 6))
                visited = set()
                while source != 65535 and source not in visited and source < size - 1:
                    visited.add(source)
                    self.fixups[(segment, source)] = (kind, flags, target)
                    if flags & 4:
                        break
                    source = self.u16(base + source)
        self.entries = self._read_entries()
        self.dgroup = self.u16(n + 14)
        self.modules = []
        imports = n + self.u16(n + 42)
        for i in range(self.u16(n + 30)):
            at = imports + self.u16(n + self.u16(n + 40) + i * 2)
            self.modules.append(self.pstring(at))
        self.import_names = imports
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_16)

    def u16(self, at):
        return struct.unpack_from('<H', self.data, at)[0]

    def u32(self, at):
        return struct.unpack_from('<I', self.data, at)[0]

    def pstring(self, at):
        return self.data[at + 1:at + 1 + self.data[at]].decode('latin1')

    def _read_entries(self):
        """All NE ordinals, including unnamed, unused and constant entries.

        Relocation segment FF denotes an ordinal in THIS module's entry table.
        It is never an actual segment index or a reference to another module.
        """
        cursor = self.header + self.u16(self.header + 4)
        end = cursor + self.u16(self.header + 6)
        if end > len(self.data):
            raise ValueError('NE entry table extends beyond file')
        entries = {}
        ordinal = 1
        terminated = cursor == end
        while cursor < end:
            bundle_at = cursor
            count = self.data[cursor]
            cursor += 1
            if count == 0:
                terminated = True
                break
            if cursor == end:
                raise ValueError('Truncated NE entry bundle type')
            typ = self.data[cursor]
            cursor += 1
            width = 0 if typ == 0 else 6 if typ == 255 else 3
            if cursor + count * width > end:
                raise ValueError('Truncated NE entry bundle')
            for _ in range(count):
                entry = {'ordinal': ordinal, 'bundle_offset': bundle_at,
                         'record_offset': cursor, 'bundle_type': typ,
                         'kind': 'unused' if typ == 0 else 'movable' if typ == 255 else 'constant' if typ == 254 else 'fixed'}
                if typ:
                    entry['flags'] = self.data[cursor]
                    entry['segment'] = self.data[cursor + 3] if typ == 255 else None if typ == 254 else typ
                    entry['offset'] = self.u16(cursor + 4 if typ == 255 else cursor + 1)
                entries[ordinal] = entry
                cursor += width
                ordinal += 1
        if not terminated:
            raise ValueError('Missing NE entry table terminator')
        return entries

    def resolve_internal(self, segment, offset):
        """Resolve a base internal target; source-type/additive application is separate."""
        if segment == 255:
            entry = self.entries.get(offset)
            if entry is None or entry['kind'] in ('unused', 'constant'):
                raise ValueError(f'Unresolved NE movable ordinal {offset}')
            segment, offset = entry['segment'], entry['offset']
        if segment not in self.segments:
            raise ValueError(f'Unknown NE segment {segment}')
        return segment, offset

    def disk(self, segment, offset):
        return self.segments[segment][0] + offset


EXPECTED = {
    "AMIMACRO.DLL": "9669f2eae676ec2601928817c6f77eadf439071ffd9972a8955716526d751488",
    "AMIMEM.DLL": "0a6b2dda623f051df8b57a80560965bf12445ceabb21e8e9efaa5236f1b936b0",
    "AMIPRO.EXE": "555506d1558d61579d5c6fee8bf5fa9d960aa05a20a5d171240ac2e0ea73cbbd",
    "AMIPROUI.DLL": "4378e439aff955fb8a7dbd3a22ba041ff4cbbfce23b20fbe1a069b9374bc7a35",
    "ASCII.FLT": "acb46d2a09633694f25d1d64b8dcab7f1b9badab3db0f2c0423bb664a3465f48",
    "EPS.FLT": "1eb5d35d2de36a0c9454c6ab750d7b873d76522409c538fbdd2f1c02d376c844",
    "W4W33F.DLL": "a2f34efd5191ee1bd71e7410a689266f861932e1c6f734ff7a3c47f3dcd95759",
    "W4W33T.DLL": "0a1fd9f33120f16f2b96a5eb7716ee35d52ad2829fc1d610eb17302bd9c8eba1"
}

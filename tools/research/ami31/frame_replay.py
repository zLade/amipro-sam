"""Check private QEMU exec,nochain logs and linear-memory samples for INVOICE."""
import argparse
from collections import defaultdict
from pathlib import Path
import re

from editor_loader import Linked
from embedded_undo import objects


def segment_trace(path, required):
    """Locate a segment by its ordered block starts without pinning its load base."""
    offsets = defaultdict(list)
    pattern = re.compile(rb"\[([0-9a-fA-F]+)/([0-9a-fA-F]+)/")
    with path.open("rb") as stream:
        for line in stream:
            if match := pattern.search(line):
                base, pc = (int(field, 16) for field in match.groups())
                offsets[base].append(pc - base)
    candidates = []
    for base, sequence in offsets.items():
        blocks = iter(sequence)
        if all(offset in blocks for offset in required):
            candidates.append(base)
    assert len(candidates) == 1, candidates
    return candidates[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("editor", "delete_log", "undo_log", "delete_entry", "undo_entry",
                "baseline_sam", "restored_sam"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    module = Linked(args.editor)
    delete = segment_trace(args.delete_log, (0x634, 0x649, 0x7A0, 0x803, 0xCC, 0x80C))
    undo = segment_trace(args.undo_log, (0x1B23, 0xE1A, 0xE4D, 0xE59, 0xEA1,
                                         0xEA7, 0xF15, 0xF34, 0xF48, 0x1064, 0x1B28))
    for path, seg, start in ((args.delete_entry, 0x4A, 0x634), (args.undo_entry, 0x3D, 0xE1A)):
        sample = path.read_bytes()
        assert len(sample) == 256
        assert sample[:20] == module.code[seg][start:start + 20]
    head = slice(0xEA7, 0xEB6)
    assert args.undo_entry.read_bytes()[0xEA7-0xE1A:0xEB6-0xE1A] == module.code[0x3D][head]
    for seg, site, target in ((0x4A, 0x7AF, (0x3E, 0xD18)), (0x4A, 0x809, (0x4A, 0xCC)),
                              (0x3D, 0x1B25, (0x3D, 0xE1A)), (0x3D, 0xF43, (0x3E, 0xD18))):
        assert module.callee(seg, site) == target
    original = objects(args.baseline_sam)
    assert set(original) == {(6, b".sdw"), (9, b".bmp")}
    assert objects(args.restored_sam) == original
    print(f"Delete segment base {delete:#x}, Undo segment base {undo:#x}; both objects restored")


if __name__ == "__main__":
    main()

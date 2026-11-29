"""Check two native call targets and a private three-save SDW delete/Undo experiment."""
import argparse
from pathlib import Path
import re

from editor_loader import Linked


def objects(path):
    data = path.read_bytes()
    pointer = data.splitlines()[-1]
    assert re.fullmatch(rb"[0-9]{8}", pointer)
    directory = int(pointer)
    lines = data[directory:].splitlines()
    assert lines[0] == b"[Embedded]"
    records = {}
    for row in lines[1:-1]:
        ident, ext, start, length, second, size = row.split()
        start, length, second, size = map(int, (start, length, second, size))
        assert 0 < start < start + length == second < second + size <= directory
        key = int(ident), ext
        assert key not in records
        records[key] = data[start:second], data[second:second + size]
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("editor", "baseline", "deleted", "restored"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    module = Linked(args.editor)
    for segment, sites, target in (
        (0x0C, [0x21BC], 0x0EB0),
        (0x2E, [0x32FC, 0x3379, 0x53BE, 0x5657], 0x19D0),
        (0x3A, [0x11DD, 0x12F2], 0x19D0),
        (0x61, [0x095C], 0x19D0),
    ):
        for site in sites:
            assert module.code[segment][site] == 0x9A
            assert module.callee(segment, site) == (0x35, target)
    baseline, deleted, restored = map(objects, (args.baseline, args.deleted, args.restored))
    bmp, sdw = (9, b".bmp"), (6, b".sdw")
    assert set(baseline) == {bmp, sdw}
    assert deleted == {bmp: baseline[bmp]}
    assert restored == baseline
    print("8 native call sites verified. Delete removed SDW 6. Undo restored both indexed blocks.")


if __name__ == "__main__":
    main()

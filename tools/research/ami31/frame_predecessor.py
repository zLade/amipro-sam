"""Verify the private QEMU traces and three invoice saves for frame 10."""
import argparse
from pathlib import Path

from frame_replay import Linked, objects, segment_trace


def frame_ids(path):
    header = path.read_bytes().split(b"[edoc]", 1)[0]
    return [int(record.splitlines()[12]) for record in header.split(b"[frm]\r\n")[1:]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("editor", "delete_log", "undo_log", "delete_entry", "undo_entry",
                 "baseline", "deleted", "restored"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    module = Linked(args.editor)
    segment_trace(args.delete_log, (0x634, 0x649, 0x776, 0x784, 0x794, 0x76E,
                                    0x7A0, 0x7B4, 0x803, 0xCC, 0x80C))
    segment_trace(args.undo_log, (0x1B23, 0xE1A, 0xE4D, 0xE59, 0xEA1, 0xEB6,
                                  0xEE0, 0xEBD, 0xEE6, 0xEEE, 0xEF9, 0xF15,
                                  0x1064, 0x1B28))
    for segment, entry, sample in ((0x4A, 0x634, args.delete_entry), (0x3D, 0xE1A, args.undo_entry)):
        assert sample.read_bytes()[:20] == module.code[segment][entry:entry + 20]
    # Compare the entire register/memory splice up to the next external call.
    offset = 0xEF9 - 0xE1A
    assert args.undo_entry.read_bytes()[offset:offset + 23] == module.code[0x3D][0xEF9:0xF10]
    assert frame_ids(args.baseline) == [6, 10, 9, 1, 7]
    assert frame_ids(args.deleted) == [6, 9, 7, 1]
    assert frame_ids(args.restored) == [6, 10, 9, 7, 1]
    assets = objects(args.baseline)
    assert set(assets) == {(6, b".sdw"), (9, b".bmp")}
    assert objects(args.deleted) == objects(args.restored) == assets
    print("Predecessor match and splice verified; frame 10 restored between 6 and 9.")


if __name__ == "__main__":
    main()

"""Verify the invoice frame-list load/save experiment with private QEMU inputs."""
import argparse
from collections import defaultdict
from pathlib import Path
import re

from editor_loader import Linked
from frame_predecessor import frame_ids, objects


def verify_blocks(log, expected):
    # Keep the order and number of visits, independent of the guest load base.
    pattern = re.compile(rb"\[([0-9a-f]+)/([0-9a-f]+)/")
    wanted = set(expected)
    by_base = defaultdict(list)
    with log.open("rb") as stream:
        for line in stream:
            if match := pattern.search(line):
                base, pc = (int(x, 16) for x in match.groups())
                if pc - base in wanted:
                    by_base[base].append(pc - base)
    assert sum(events == expected for events in by_base.values()) == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("editor", "open_log", "simple_log", "undo_save_log", "insert_memory",
                 "writer_memory", "baseline", "simple", "undo", "second_cycle"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    module = Linked(args.editor)
    assert module.callee(0x0C, 0x08D0) == (0x4A, 0x0347)
    assert module.callee(0x3A, 0x3BFC) == (0x3A, 0x2A0F)
    assert args.insert_memory.read_bytes()[0x18:0x2B] == module.code[0x4A][0x35F:0x372]
    assert args.writer_memory.read_bytes()[0x65:0x70] == module.code[0x3A][0x3C05:0x3C10]
    ordinary = [0x347, 0x372]
    prepend = [0x347, 0x365, 0x4C2]
    verify_blocks(args.open_log, ordinary + [0x3F0, 0x4C2] +
                  (ordinary + [0x46D, 0x4C2]) * 2 + prepend * 2)
    visit = [0x3BD2, 0x3C05]
    for log in (args.simple_log, args.undo_save_log):
        verify_blocks(log, [0x3BB8, 0x3BC3] + visit * 3 + [0x3BC9] + visit * 2)
    initial = [6, 10, 9, 1, 7]
    assert frame_ids(args.baseline) == frame_ids(args.second_cycle) == initial
    assert frame_ids(args.simple) == frame_ids(args.undo) == [6, 10, 9, 7, 1]
    assets = objects(args.baseline)
    assert set(assets) == {(6, b".sdw"), (9, b".bmp")}
    assert all(objects(path) == assets for path in (args.simple, args.undo, args.second_cycle))
    print("Two head insertions on load; three plus two linked-list visits on both saves.")


if __name__ == "__main__":
    main()

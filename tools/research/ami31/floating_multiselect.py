"""Verify the private English 3.1 floating-frame multi-selection menu experiment."""
import argparse
import json
from pathlib import Path

from PIL import Image
from editor_loader import Linked
from frame_predecessor import frame_ids
from frame_replay import segment_trace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("editor", "ui_dll", "captures", "sams"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    editor, ui = Linked(args.editor), Linked(args.ui_dll)
    assert editor.callee(0x31, 0x7C7) == (0x31, 0x1531)
    assert editor.callee(0x31, 0x15CC) == (0x18, 0x197)
    assert ui.callee(4, 0x137F) == ("USER", 155)
    captures = args.captures
    gate = (captures / "zm-gate.bin").read_bytes()
    assert gate[0x15D1-0x15BC:] == editor.code[0x31][0x15D1:0x15E7]
    assert (captures / "zm-menu-entry.bin").read_bytes() == ui.code[4][0x1364:0x137F]
    segment_trace(captures / "zm-menu-two.log", (0x1531, 0x15C4, 0x15D1, 0x15E4, 0x1749))
    for tag, count in (("one", 1), ("two", 2)):
        counts = dict(json.loads((captures / f"zm-gate-{tag}.json").read_bytes()))
        flags = {item: flag for flag, item, _ in json.loads((captures / f"zm-menu-{tag}.json").read_bytes())}
        for item in (407, 408):
            assert counts[item] == count and flags[item] == (0 if count == 1 else 3)
        assert flags[404] == (3 if count == 1 else 0)
    for name in ("ZMIX31", "ZMFR31", "ZMBK31"):
        assert frame_ids(args.sams / (name + ".SAM")) == [6, 9, 10]
    def region(name):
        with Image.open(captures / (name + ".png")) as pic:
            assert pic.size == (640, 480)
            return pic.convert("RGB").crop((133, 155, 210, 182)).tobytes()
    initial = region("zmix-start")
    for attempt in ("bring", "back"):
        for stage in ("plain", "open"):
            assert region(f"zm-{attempt}-{stage}") == initial
    print("Both commands disabled at count two; all three frame IDs and the reopened overlap agree.")


if __name__ == "__main__":
    main()

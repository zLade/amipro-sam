"""Check the private three-save/two-repaint invoice overlap experiment."""
import argparse
import json
from pathlib import Path
import re

from PIL import Image
from editor_loader import Linked
from frame_predecessor import frame_ids


def story_order(path):
    ids = frame_ids(path)
    tables = [i for i in ids if i in (1, 7)]
    body = path.read_bytes().split(b"[edoc]\r\n", 1)[1].split(b"\r\n>\r\n", 1)[0]
    return tables, [tables[int(i)] for i in re.findall(rb"<:t(\d+)>", body)]


def pixels(path):
    with Image.open(path) as image:
        assert image.size == (640, 480)
        return image.convert("RGB").crop((218, 108, 539, 185)).tobytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("editor", "live_entry", "input", "saved", "resaved", "visits_before",
                 "visits_after", "before", "after", "one", "seven", "neither"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    editor = Linked(args.editor)
    assert editor.callee(0x7E, 0x196F) == (0x7F, 0)
    sample = args.live_entry.read_bytes()
    assert len(sample) == 64
    assert sample[0x13:0x1F] == editor.code[0x7F][0x13:0x1F]
    for path, disk in ((args.input, [1, 7]), (args.saved, [7, 1]), (args.resaved, [1, 7])):
        assert story_order(path) == (disk, [7, 1])
    for path in (args.visits_before, args.visits_after):
        visits = json.loads(path.read_bytes())
        assert [ip for ip, _ in visits] == [0x19, 0x19]
        # Remove the transient bit 0400 before matching the on-disk flag words.
        assert [(flags & ~0x400, field, rect) for _, (flags, field, rect, _) in visits] == [
            (0x1800C4, 7424, [1077, 720, 9700, 2052]),
            (0x180084, 0, [1450, 720, 10828, 10754]),
        ]
    before, after, one, seven, neither = map(pixels, (
        args.before, args.after, args.one, args.seven, args.neither))
    assert before == after
    competing = 0
    for offset in range(0, len(before), 3):
        pixel = slice(offset, offset + 3)
        if len({one[pixel], seven[pixel], neither[pixel]}) == 3:
            assert before[pixel] == one[pixel]
            competing += 1
    assert competing == 394
    print("7 then 1 on both repaints; 394 competing pixels match frame 1; 24717 pixels unchanged.")


if __name__ == "__main__":
    main()

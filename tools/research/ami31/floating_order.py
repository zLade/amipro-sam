"""Verify the private floating-frame order experiment in English Ami Pro 3.1."""
import argparse
from pathlib import Path

from PIL import Image
from editor_loader import Linked
from frame_order import verify_blocks
from frame_predecessor import frame_ids, objects


def pixels(folder, name):
    with Image.open(folder / f"zf-{name}.png") as image:
        assert image.size == (640, 480)
        return image.convert("RGB").crop((134, 157, 192, 177)).tobytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("editor", "capture_dir", "sam_dir"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    editor = Linked(args.editor)
    captures = args.capture_dir
    for name, entry, unlink, insert, blocks in (
        ("bring", 0xBAD, 0xC1B, 0xC53, [0xBAD, 0xC16, 0x2B2, 0x319, 0xC4F,
                                         0x347, 0x423, 0x46D, 0x480, 0xC56]),
        ("back", 0xE50, 0xECC, 0xF1B, [0xE50, 0xEC7, 0x2B2, 0x32B, 0xF17,
                                        0x347, 0x432, 0x493, 0x4B9, 0xF1E]),
    ):
        sample = (captures / f"zf-{name}-entry.bin").read_bytes()
        assert len(sample) == 32 and sample[:16] == editor.code[0x4A][entry:entry + 16]
        verify_blocks(captures / f"zf-{name}.log", blocks)
        assert editor.callee(0x4A, unlink) == (0x4A, 0x2B2)
        assert editor.callee(0x4A, insert) == (0x4A, 0x347)
    base, front, back = [args.sam_dir / f"{name}.SAM" for name in ("ZFPAIR", "ZFUP31", "ZFDN31")]
    assert frame_ids(base) == frame_ids(back) == [6, 9]
    assert frame_ids(front) == [9, 6]
    original, saved = objects(base), objects(front)
    assert objects(back) == saved and original.keys() == saved.keys()
    assert all(original[key][0] == saved[key][0] for key in original)
    sdw, bmp, initial, up, down = [pixels(captures, name) for name in
                                   ("sdw", "bmp", "base", "front-plain", "back-plain")]
    assert initial == down == bmp == pixels(captures, "back-reopen")
    assert up == pixels(captures, "front-reopen")
    black = bytes(3)
    competing = 0
    for pos in range(0, len(up), 3):
        pixel = slice(pos, pos + 3)
        if sdw[pixel] == black and bmp[pixel] != black:
            assert up[pixel] == black
            competing += 1
        else:
            assert up[pixel] == down[pixel]
    assert competing == 247
    print("Both command paths verified; 247 pixels switch foreground and persist on reopen.")


if __name__ == "__main__":
    main()

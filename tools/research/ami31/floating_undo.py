"""Verify private QEMU results for Undo after a floating-frame stacking command."""
import argparse
from pathlib import Path

from PIL import Image
from editor_loader import Linked
from frame_predecessor import frame_ids
from frame_replay import segment_trace


def crop(folder, name):
    with Image.open(folder / (name + ".png")) as pic:
        assert pic.size == (640, 480)
        return pic.convert("RGB").crop((134, 157, 192, 177)).tobytes()


def body(path):
    return path.read_bytes().split(b"[edoc]\r\n", 1)[1].split(b"\r\n\r\n>\r\n", 1)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("editor", "captures", "sams"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    editor = Linked(args.editor)
    code = editor.code[0x3D]
    assert editor.callee(0x3D, 0x1FCA) == (0x3D, 0x1DD7)
    assert int.from_bytes(code[0x1A56:0x1A58], "little") == 0x1AD6
    assert editor.callee(0x3D, 0x1AD8) == (0x3D, 0x0178)
    assert (args.captures / "zu-dispatch.bin").read_bytes() == code[0x1AD6:0x1ADE]
    front = crop(args.captures, "zf-front-reopen")
    back = crop(args.captures, "zf-back-reopen")
    assert front != back
    for name, initial, final, order, files, command in (
        ("bring", back, front, [9, 6], ("ZUBR31", "ZHBR31"), (0xBAD, 0xC16, 0x2B2, 0xC4F, 0x347, 0x480)),
        ("back", front, back, [6, 9], ("ZUBK31", "ZHBK31"), (0xE50, 0xEC7, 0x2B2, 0xF17, 0x347, 0x4B9)),
    ):
        assert crop(args.captures, f"zu-{name}-base") == initial
        for state in ("applied", "undo", "reopen"):
            assert crop(args.captures, f"zu-{name}-{state}") == final
        assert crop(args.captures, f"zu-history-{name}-result") == final
        segment_trace(args.captures / f"zu-{name}-command.log", command)
        segment_trace(args.captures / f"zu-history-{name}-undo.log",
                      (0x1FB8, 0x1DD7, 0x1A4C, 0x1AD6, 0x178, 0x1ADB))
        for filename in files:
            path = args.sams / (filename + ".SAM")
            assert frame_ids(path) == order and body(path) == b"<:#247,9751>"
    control = args.sams / "ZHX31.SAM"
    assert frame_ids(control) == [9, 6] and body(control) == b"x"
    print("Front and back persist. With pending typing, Undo removes x in both cases.")


if __name__ == "__main__":
    main()

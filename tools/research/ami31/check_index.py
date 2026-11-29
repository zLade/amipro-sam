"""Recheck the entry index against locally supplied English 3.1 modules."""
import hashlib
import json
from pathlib import Path

from editor_loader import Linked
from inputs import input_path


def location(label):
    return tuple(int(value, 16) for value in label.split(":"))


def main():
    path = Path(__file__).resolve().parents[3] / "docs/research/ami31-editor-index.json"
    index = json.loads(path.read_bytes())
    modules = {name: Linked(input_path(name)) for name in index["modules"]}
    for name, module in modules.items():
        assert module.digest == index["modules"][name]
    for row in index["entries"]:
        segment, offset = location(row["entry"])
        code = modules[row["module"]].code[segment]
        assert offset < len(code)
        assert hashlib.sha256(code[offset:offset + 16]).hexdigest() == row["entry_prefix_sha256"]
    for row in index["sam_calls"]:
        target = modules["AMIPRO.EXE"].callee(*location(row["target_site"]))
        assert target == location(row["resolved_callee"])
    print(len(index["entries"]), "entry fingerprints and", len(index["sam_calls"]), "SAM calls verified")


if __name__ == "__main__":
    main()

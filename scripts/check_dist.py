#!/usr/bin/env python3
"""Fail if a built wheel contains legacy or unrelated top-level packages."""

import sys
import zipfile
from pathlib import Path


def main() -> int:
    wheels = list((Path(__file__).resolve().parents[1] / "dist").glob("*.whl"))
    if len(wheels) != 1:
        print(f"[x] expected exactly one wheel, found {len(wheels)}", file=sys.stderr)
        return 1
    wheel = wheels[0]
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        if not names:
            print(f"[x] {wheel.name} is empty", file=sys.stderr)
            return 1
        metadata_name = next((name for name in names if name.endswith(".dist-info/METADATA")), None)
        if metadata_name is None:
            print(f"[x] {wheel.name} has no package metadata", file=sys.stderr)
            return 1
        metadata = archive.read(metadata_name).decode("utf-8")
        metadata_lines = metadata.splitlines()
        if "Name: cred-spray" not in metadata_lines or "Version: 1.0.0" not in metadata_lines:
            print(f"[x] {wheel.name} has unexpected package identity", file=sys.stderr)
            return 1
        invalid = []
        for name in names:
            top = name.split("/", 1)[0]
            if top != "cred_spray" and not (top.startswith("cred_spray-") and top.endswith(".dist-info")):
                invalid.append(name)
        if invalid:
            print(f"[x] unexpected wheel entries: {invalid[:10]}", file=sys.stderr)
            return 1
    print(f"[ok] {wheel.name} contains only cred_spray and its dist-info metadata")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

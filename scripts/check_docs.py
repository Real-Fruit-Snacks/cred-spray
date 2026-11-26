#!/usr/bin/env python3
"""Static release checks for documentation, local assets, and package metadata."""

import re
import struct
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

import tomllib

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.references: list[tuple[str, str]] = []
        self.stylesheets: list[str] = []
        self.has_viewport = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(values["id"] or "")
        if tag == "meta" and values.get("name") == "viewport":
            self.has_viewport = True
        for attribute in ("href", "src"):
            if values.get(attribute):
                reference = values[attribute] or ""
                self.references.append((attribute, reference))
                if tag == "link" and attribute == "href" and values.get("rel") == "stylesheet":
                    self.stylesheets.append(reference)


def png_size(path: Path) -> tuple[int, int]:
    with path.open("rb") as handle:
        header = handle.read(24)
    if len(header) != 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        raise ValueError("invalid PNG header")
    return struct.unpack(">II", header[16:24])


def main() -> int:
    errors: list[str] = []

    def require(condition: bool, message: str) -> None:
        if not condition:
            errors.append(message)

    page_path = DOCS / "index.html"
    page = PageParser()
    page.feed(page_path.read_text(encoding="utf-8"))
    require(page.has_viewport, "docs/index.html needs a viewport meta element")
    require(
        page.stylesheets == ["rfs.css", "rfs-components.css", "styles.css"],
        f"stylesheet order is wrong: {page.stylesheets}",
    )
    for attribute, reference in page.references:
        if reference.startswith("#"):
            require(reference[1:] in page.ids, f"missing anchor target: {reference}")
            continue
        parsed = urlsplit(reference)
        if parsed.scheme or parsed.netloc or reference.startswith(("mailto:", "data:")):
            continue
        target = DOCS / PurePosixPath(unquote(parsed.path))
        require(target.is_file(), f"broken local {attribute}: {reference}")
    require('href="#"' not in page_path.read_text(encoding="utf-8"), "placeholder href found")

    for name in ("dark", "light"):
        svg = DOCS / "assets" / f"cover-{name}.svg"
        png = DOCS / "assets" / f"cover-{name}.png"
        social = DOCS / "assets" / f"social-{name}.png"
        for path in (svg, png, social):
            require(path.is_file() and path.stat().st_size > 0, f"missing artwork: {path.relative_to(ROOT)}")
        if svg.is_file():
            try:
                root = ET.parse(svg).getroot()
                require(root.get("viewBox") == "0 0 1200 560", f"wrong viewBox in {svg.name}")
            except ET.ParseError as exc:
                errors.append(f"invalid {svg.name}: {exc}")
        for path, expected in ((png, (1200, 560)), (social, (1280, 640))):
            if path.is_file():
                try:
                    require(png_size(path) == expected, f"wrong dimensions for {path.name}: {expected}")
                except ValueError as exc:
                    errors.append(f"{path.name}: {exc}")

    public_suffixes = {".md", ".html", ".css", ".js", ".yml", ".yaml", ".toml", ".svg"}
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in public_suffixes:
            continue
        if any(part in {".venv", ".git", "build", "dist", "__pycache__"} for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(ROOT)
        for forbidden in ("Rapids", "Catppuccin", "fonts.googleapis.com", "{{GITHUB_URL}}", "{{REPO_DESC"):
            require(forbidden not in text, f"legacy or placeholder content {forbidden!r} in {relative}")

    with (ROOT / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    requirement_lines = [
        line.strip()
        for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    require(
        requirement_lines == project["dependencies"], "requirements.txt differs from project dependencies"
    )
    require(project["name"] == "cred-spray", "wrong package name")
    require(project["version"] == "1.0.0", "documentation check expects release 1.0.0")

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for relative in ("docs/USAGE.md", "docs/PROTOCOLS.md", "docs/assets/cover-dark.svg"):
        require((ROOT / relative).is_file(), f"missing README target: {relative}")
        require(relative in readme, f"README does not reference {relative}")
    for document in (DOCS / "USAGE.md", DOCS / "PROTOCOLS.md"):
        text = document.read_text(encoding="utf-8")
        for link in re.findall(r"\[[^]]+\]\(([^)]+)\)", text):
            if urlsplit(link).scheme or link.startswith("#"):
                continue
            require(
                (document.parent / link.split("#", 1)[0]).is_file(), f"broken link {link} in {document.name}"
            )

    if errors:
        for error in errors:
            print(f"[x] {error}", file=sys.stderr)
        return 1
    print("[ok] documentation anchors, local assets, artwork, identity, and dependencies are consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

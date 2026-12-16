#!/usr/bin/env python3
"""Check docs/site.json and the pages it publishes, by the rules in docs/SITE.md.

    python scripts/check_site_docs.py [repo-root]

A docs site skips a page that breaks a rule, without telling you; this fails
instead. Errors exit 1. Warnings (raw HTML, which the site drops) only print.
No docs/site.json is fine: nothing is published. Stdlib only.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MAX_PAGES = 30
MAX_PAGE_BYTES = 256 * 1024
MAX_SITE_BYTES = 64 * 1024
FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*\.md$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
RESERVED = {"index", "overview"}
FENCE_RE = re.compile(r"^\s{0,3}(```|~~~)")
HTML_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9-]*(\s[^>]*)?/?>")
CODE_SPAN_RE = re.compile(r"`+[^`]*`+")


def check(root: Path) -> tuple[list[str], list[str]]:
    """(errors, warnings) for root/docs/site.json."""
    docs = root / "docs"
    site = docs / "site.json"
    if not site.exists():
        return [], []
    errors: list[str] = []
    warnings: list[str] = []

    raw = site.read_bytes()
    if len(raw) > MAX_SITE_BYTES:
        return [f"docs/site.json is {len(raw)} bytes; the limit is {MAX_SITE_BYTES}"], []
    try:
        doc = json.loads(raw)
    except ValueError as err:
        return [f"docs/site.json is not valid JSON: {err}"], []
    if not isinstance(doc, dict) or not isinstance(doc.get("pages"), list):
        return ['docs/site.json must be an object with a "pages" array'], []

    pages = doc["pages"]
    if len(pages) > MAX_PAGES:
        errors.append(f"{len(pages)} pages; at most {MAX_PAGES} are published")
    seen: set[str] = set()
    for i, page in enumerate(pages[:MAX_PAGES]):
        where = f"pages[{i}]"
        if not isinstance(page, dict):
            errors.append(f"{where} must be an object")
            continue
        file = page.get("file")
        title = page.get("title")
        if not isinstance(file, str) or not FILE_RE.match(file):
            errors.append(f"{where}.file {file!r} must be a .md file directly in docs/ "
                          f"(matching {FILE_RE.pattern})")
            continue
        where = f"{where} ({file})"
        if not isinstance(title, str) or not title.strip() or len(title) > 64:
            errors.append(f"{where}: title must be 1 to 64 characters")
        slug = page.get("slug", file[:-3].lower().replace("_", "-"))
        if not isinstance(slug, str) or len(slug) > 48 or not SLUG_RE.match(slug):
            errors.append(f"{where}: slug {slug!r} must match {SLUG_RE.pattern}, "
                          "at most 48 characters")
        elif slug in RESERVED:
            errors.append(f"{where}: slug {slug!r} is reserved; set another with \"slug\"")
        elif slug in seen:
            errors.append(f"{where}: slug {slug!r} is already used by an earlier page")
        else:
            seen.add(slug)

        path = docs / file
        if not path.is_file():
            errors.append(f"{where}: docs/{file} does not exist")
            continue
        text = path.read_bytes()
        if len(text) > MAX_PAGE_BYTES:
            errors.append(f"{where}: {len(text)} bytes; pages are read up to {MAX_PAGE_BYTES}")
        for lineno, line in raw_html_lines(text.decode("utf-8", errors="replace")):
            warnings.append(f"docs/{file}:{lineno}: raw HTML is dropped by the site "
                            f"(use Markdown): {line.strip()[:80]}")
    return errors, warnings


def raw_html_lines(text: str) -> list[tuple[int, str]]:
    """Lines with an HTML tag outside fenced code and code spans."""
    found = []
    fenced = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if FENCE_RE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        if HTML_RE.search(CODE_SPAN_RE.sub("", line)):
            found.append((lineno, line))
    return found


def main() -> int:
    if len(sys.argv) > 2:
        raise SystemExit("usage: check_site_docs.py [repo-root]")
    root = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(__file__).resolve().parents[1]
    errors, warnings = check(root)
    for w in warnings:
        print(f"::warning::{w}")
    for e in errors:
        print(f"::error::{e}")
    if errors:
        return 1
    if (root / "docs" / "site.json").exists():
        print("docs/site.json is valid")
    else:
        print("no docs/site.json: no docs are published")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

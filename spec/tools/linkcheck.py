#!/usr/bin/env python3
"""Check that every relative Markdown link of the documentation resolves.

    python3 spec/tools/linkcheck.py [PATH ...]

PATH is a file or a directory; the default is docs, readme.md, RELEASING.md and
AGENTS.md of the repository. A link to a file must name an existing path, and a
"#fragment" on a Markdown file must be a heading (or an HTML id) of it, as
GitHub slugs them. Links with a scheme are not fetched. Exit status 1 when a
link is broken.
"""

import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT = ["docs", "readme.md", "RELEASING.md", "AGENTS.md"]

LINK = re.compile(r"\]\(\s*<?([^()<>\s]*(?:\([^()\s]*\)[^()<>\s]*)*)>?(?:\s+\"[^\"]*\")?\s*\)")
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")
HTML_ID = re.compile(r"<[^>]*\b(?:id|name)=\"([^\"]+)\"")


def prose(path):
    """The lines of a file outside fenced code blocks, with their numbers."""
    fence = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        mark = FENCE.match(line)
        if mark:
            fence = None if fence == mark.group(1) else fence or mark.group(1)
            continue
        if fence is None:
            yield number, line


def slug(heading):
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>`]+>(?=[^`]*(?:`[^`]*`[^`]*)*$)", "", text)
    text = text.replace("`", "").replace("*", "").strip().lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def anchors(path, cache={}):
    if path not in cache:
        found, seen = set(), {}
        for _, line in prose(path):
            found.update(HTML_ID.findall(line))
            heading = HEADING.match(line)
            if heading:
                name = slug(heading.group(1))
                count = seen.get(name, 0)
                seen[name] = count + 1
                found.add(f"{name}-{count}" if count else name)
        cache[path] = found
    return cache[path]


def check(path):
    broken, total = [], 0
    for number, line in prose(path):
        line = re.sub(r"(`+).*?\1", "code", line)
        for target in LINK.findall(line):
            if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                continue
            total += 1
            name, _, fragment = target.partition("#")
            to = path if not name else (path.parent / urllib.parse.unquote(name)).resolve()
            why = None
            if not to.exists():
                why = "no such file"
            elif fragment and to.suffix == ".md" and fragment not in anchors(to):
                why = "no such heading"
            if why:
                shown = path.relative_to(ROOT) if path.is_relative_to(ROOT) else path
                broken.append(f"{shown}:{number}: {target}: {why}")
    return broken, total


def main(args):
    files = []
    for arg in args or [str(ROOT / p) for p in DEFAULT]:
        path = Path(arg).resolve()
        if path.is_dir():
            files.extend(sorted(path.rglob("*.md")))
        elif path.exists():
            files.append(path)
    broken, total = [], 0
    for path in files:
        more, count = check(path)
        broken += more
        total += count
    for line in broken:
        print(line)
    print(f"{len(files)} files, {total} relative links, {len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

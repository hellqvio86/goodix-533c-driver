#!/usr/bin/env python3
"""Generate RPM %changelog and GitHub Release notes from CHANGELOG.md."""

from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path
import re
import sys

HEADER_RE = re.compile(r"^## \[([^\]]+)\]\s*-\s*(\d{4}-\d{2}-\d{2})\s*$")
MAINTAINER = "Olof Hellqvist <olof.hellqvist@gmail.com>"


def parse_changelog(text: str) -> list[tuple[str, str, list[str]]]:
    entries: list[tuple[str, str, list[str]]] = []
    current: tuple[str, str, list[str]] | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        match = HEADER_RE.match(line)
        if match:
            if current is not None:
                entries.append(current)
            current = (match.group(1), match.group(2), [])
            continue
        if current is not None and line.strip():
            current[2].append(line)

    if current is not None:
        entries.append(current)
    return entries


def format_rpm_changelog(entries: list[tuple[str, str, list[str]]]) -> str:
    blocks: list[str] = []
    for version, date_str, lines in entries:
        rpm_date = datetime.strptime(date_str, "%Y-%m-%d").strftime("%a %b %d %Y")
        header = f"* {rpm_date} {MAINTAINER} - {version}-1"
        body = "\n".join(lines)
        blocks.append(f"{header}\n{body}")
    return "%changelog\n" + "\n\n".join(blocks) + "\n"


def update_spec(spec_path: Path, changelog_text: str) -> None:
    spec_text = spec_path.read_text(encoding="utf-8")
    marker = "\n%changelog"
    idx = spec_text.find(marker)
    if idx == -1:
        raise ValueError(f"No %changelog section found in {spec_path}")
    updated = spec_text[: idx + 1] + changelog_text
    spec_path.write_text(updated, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--changelog",
        type=Path,
        default=Path("CHANGELOG.md"),
        help="Path to CHANGELOG.md",
    )
    parser.add_argument(
        "--rpm-spec",
        type=Path,
        help="Update %%changelog in the given .spec file",
    )
    parser.add_argument(
        "--release-notes",
        metavar="VERSION",
        help="Print markdown release notes for VERSION",
    )
    args = parser.parse_args()

    entries = parse_changelog(args.changelog.read_text(encoding="utf-8"))
    if not entries:
        print(f"No version sections found in {args.changelog}", file=sys.stderr)
        return 1

    if args.rpm_spec:
        update_spec(args.rpm_spec, format_rpm_changelog(entries))

    if args.release_notes:
        for version, _, lines in entries:
            if version == args.release_notes:
                print("\n".join(lines))
                return 0
        print(f"Version {args.release_notes} not found in {args.changelog}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

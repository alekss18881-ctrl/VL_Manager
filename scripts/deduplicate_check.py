#!/usr/bin/env python3
"""Deduplicate manually maintained temp/CHECK.txt using update.py's identity rule."""
import re
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from update import dedup_key

CHECK_FILE = SCRIPT_DIR.parent / "temp" / "CHECK.txt"
LINK_RE = re.compile(r"""(?:vless|trojan|hysteria2?|hy2)://[^\s"'<>]+""", re.IGNORECASE)


def main():
    if not CHECK_FILE.exists():
        print("temp/CHECK.txt not found; skipping.")
        return

    original = CHECK_FILE.read_text(encoding="utf-8")
    seen = set()
    output = []
    removed = 0

    for line in original.splitlines():
        matches = list(LINK_RE.finditer(line))
        if not matches:
            output.append(line)
            continue

        prefix = line[:matches[0].start()].strip()
        if prefix:
            output.append(prefix)

        for match in matches:
            link = match.group(0)
            key = dedup_key(link)
            if key in seen:
                removed += 1
                continue
            seen.add(key)
            output.append(link)

    result = "\n".join(output) + ("\n" if output else "")
    if result != original:
        CHECK_FILE.write_text(result, encoding="utf-8")
    print(f"CHECK.txt: removed {removed} duplicate links; kept {len(seen)} unique links.")


if __name__ == "__main__":
    main()

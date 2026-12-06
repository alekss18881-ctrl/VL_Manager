#!/usr/bin/env python3
"""Safely deduplicate temp/CHECK.txt and refresh its metadata."""
import re
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from update import dedup_key

CHECK_FILE = SCRIPT_DIR.parent / "temp" / "CHECK.txt"
LINK_RE = re.compile(r"""(?:vless|trojan|hysteria2?|hy2)://[^\s"'<>]+""", re.IGNORECASE)
ERROR_SUFFIX_RE = re.compile(r"%20%20%23%20SINGBOX_FAILED:.*$", re.IGNORECASE)
ANNOUNCE_PREFIX = "#announce: https://t.me/vpnrouter1_bot"


def main():
    if not CHECK_FILE.exists():
        print("temp/CHECK.txt not found; skipping.")
        return

    original = CHECK_FILE.read_text(encoding="utf-8")
    seen = set()
    output = []
    removed = 0

    for line in original.splitlines():
        # Keep metadata and ordinary text exactly as separate lines.
        matches = list(LINK_RE.finditer(line))
        if not matches:
            output.append(line)
            continue

        prefix = line[:matches[0].start()].strip()
        if prefix:
            output.append(prefix)

        for match in matches:
            link = match.group(0)
            # Remove Sing-Box diagnostic text that was accidentally URL-encoded
            # into the display fragment by an earlier export.
            link = ERROR_SUFFIX_RE.sub("", link)
            key = dedup_key(link)
            if key in seen:
                removed += 1
                continue
            seen.add(key)
            output.append(link)

    update_label = datetime.now(ZoneInfo("Europe/Moscow")).strftime("%H:%M %d/%m/%Y МСК")
    announce = f"{ANNOUNCE_PREFIX} · {len(seen)} configs · last update: {update_label}"
    stats = f"#check-info: keys={len(seen)} | last-update={update_label}"

    metadata = []
    announce_written = False
    stats_written = False
    for line in output:
        if line.startswith("#announce:"):
            if not announce_written:
                metadata.append(announce)
                announce_written = True
        elif line.startswith("#check-info:"):
            if not stats_written:
                metadata.append(stats)
                stats_written = True
        else:
            metadata.append(line)

    insert_at = next(
        (i + 1 for i, line in enumerate(metadata)
         if line.startswith("#profile-update-interval:")),
        len(metadata),
    )
    if not announce_written:
        metadata.insert(insert_at, announce)
        insert_at += 1
    if not stats_written:
        metadata.insert(insert_at, stats)

    # IMPORTANT: real newline characters, not the two literal characters "\\n".
    result = "\n".join(metadata) + ("\n" if metadata else "")
    if result != original:
        CHECK_FILE.write_text(result, encoding="utf-8")
    print(f"CHECK.txt: removed {removed} duplicates; {len(seen)} unique keys; updated {update_label}.")


if __name__ == "__main__":
    main()

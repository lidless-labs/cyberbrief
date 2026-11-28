#!/usr/bin/env python3
"""Refresh the vendored IANA root TLD list using only the standard library."""

from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

SOURCE_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
DESTINATION = Path(__file__).with_name("iana_tlds.txt")


def main() -> None:
    with urlopen(SOURCE_URL, timeout=20) as response:
        upstream = response.read().decode("ascii")
    lines = upstream.splitlines()
    if not lines or not lines[0].startswith("# Version "):
        raise SystemExit("IANA response did not contain the expected version header")
    tlds = [line for line in lines[1:] if line and line.isascii() and line.replace("-", "").isalnum()]
    if len(tlds) < 1000 or tlds != sorted(tlds):
        raise SystemExit("IANA response did not look like a sorted root TLD list")
    retrieved = datetime.now(timezone.utc).date().isoformat()
    DESTINATION.write_text(
        f"# Source: {SOURCE_URL}\n# Retrieved: {retrieved}\n{upstream}",
        encoding="ascii",
    )


if __name__ == "__main__":
    main()

"""Refresh the vendored public suffix list. Run by a person, then review the diff.

    python tools/refresh_psl.py            # fetch to a temporary file and print what changed
    python tools/refresh_psl.py --write    # replace src/registrata/data/* and the provenance

The package never fetches the list at runtime. One request, to the one URL the list's own header
names.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import urllib.request
from pathlib import Path

URL = "https://publicsuffix.org/list/public_suffix_list.dat"
DATA = Path(__file__).resolve().parent.parent / "src" / "registrata" / "data"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    request = urllib.request.Request(
        URL, headers={"User-Agent": "registrata-refresh-psl"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
        raw = response.read()
    text = raw.decode("utf-8")
    version = re.search(r"^// VERSION: (.+)$", text, re.M)
    commit = re.search(r"^// COMMIT: (\w+)$", text, re.M)
    if not (version and commit and "Mozilla Public License" in text):
        raise SystemExit("not the public suffix list: header lines missing")
    pin = json.loads(
        (DATA / "public_suffix_list.provenance.json").read_text(encoding="utf-8")
    )
    digest = hashlib.sha256(raw).hexdigest()
    print(
        f"pinned {pin['list_version']} {pin['sha256'][:12]}; fetched {version[1]} {digest[:12]}"
    )
    if not args.write:
        return 0
    (DATA / "public_suffix_list.dat").write_bytes(raw)
    pin.update(
        fetched=datetime.datetime.now(datetime.UTC).date().isoformat(),
        list_version=version[1],
        list_commit=commit[1],
        sha256=digest,
        size=len(raw),
    )
    (DATA / "public_suffix_list.provenance.json").write_text(
        json.dumps(pin, indent=2) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
Download raw game JSON for unconfirmed soul breaks from FFRK Toolkit.

Soul breaks whose "✓" column is blank in data/raw/sbs.csv (run fetch_sheets.py
first; --which confirmed/all picks other rows, e.g. to test against) are looked up in the submission list, and each match is written to
data/raw/toolkit/<soul break id>.json. That's the response with its embedded
JSON strings parsed. Paging stops once every wanted id has been found, ids
that already have a file are skipped, and every request is throttled
(--delay) so we don't put load on the toolkit's server.
"""
import argparse
import csv
import json
import sys
import time
from pathlib import Path
from typing import Dict

import requests

ENDPOINT = "https://www.ffrktoolkit.com/ffrk_friend_code.php"


class Toolkit():
    def __init__(self, delay: float):
        self.delay = delay
        self.last_request = 0.0
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "ffrk.xyz soul break fetcher (low-rate, sequential)"

    def get(self, **params) -> dict:
        for attempt in range(4):
            wait = self.last_request + self.delay - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self.last_request = time.monotonic()
            try:
                response = self.session.get(ENDPOINT, params=params, timeout=30)
                response.raise_for_status()
                return response.json()
            except (requests.RequestException, ValueError) as e:
                backoff = self.delay * 4 ** (attempt + 1)
                print(f"  ⚠ {params}: {e}; retrying in {backoff:.0f}s", file=sys.stderr)
                time.sleep(backoff)
        raise RuntimeError(f"Giving up on {params}")

    def latest(self, page_number: int) -> dict:
        return self.get(function="fetch_latest", region="JAPAN", pageNumber=page_number, search="")

    def soulbreak(self, requested_id: str) -> dict:
        return self.get(function="fetch_soulbreak", requested_id=requested_id)


def sheet_ids(sbs_csv: Path, which: str) -> set[int]:
    """Soul break ids from the sheet, filtered on the "✓" (JSON confirmed) column."""
    with open(sbs_csv, encoding="utf-8") as f:
        rows = [row for row in csv.DictReader(f) if row["ID"].isdigit()]
    if which != "all":
        rows = [row for row in rows if (row["✓"] == "✓") == (which == "confirmed")]
    return {int(row["ID"]) for row in rows}


def parse_embedded(details: dict) -> dict:
    """The modal's fields hold JSON as strings; decode them so the file is plain JSON."""
    parsed = dict(details)
    for key in ("soulbreakJson", "abilityJson", "guardianSummonJson"):
        if isinstance(parsed.get(key), str):
            parsed[key] = json.loads(parsed[key])
    return parsed


def main():
    base_path = Path(__file__).parent.parent
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--input", type=Path,
        default=base_path / "data" / "raw" / "sbs.csv",
        help="Soul break sheet CSV (default: data/raw/sbs.csv)",
    )
    parser.add_argument(
        "--output", type=Path,
        default=base_path / "data" / "raw" / "toolkit",
        help="Dir for raw <id>.json files (default: data/raw/toolkit)",
    )
    parser.add_argument(
        "--which", choices=["unconfirmed", "confirmed", "all"], default="unconfirmed",
        help="Sheet rows to fetch, by the ✓ column (default: unconfirmed)",
    )
    parser.add_argument("--delay", type=float, default=2.0, help="Seconds between requests (default: 2)")
    parser.add_argument("--max-pages", type=int, help="Stop paging the submission list after this many pages")
    parser.add_argument("--limit", type=int, help="Download at most this many soul breaks")
    parser.add_argument("--dry-run", action="store_true", help="Page the list and report matches without downloading")
    args = parser.parse_args()

    args.output.mkdir(parents=True, exist_ok=True)
    wanted = sheet_ids(args.input, args.which)
    have = {int(p.stem) for p in args.output.glob("*.json") if p.stem.isdigit()}
    wanted -= have
    print(f"{len(wanted)} {args.which} soul breaks to look for ({len(have)} already downloaded)")
    if not wanted:
        return

    toolkit = Toolkit(args.delay)

    # Newest first, so the first submission seen for an id is its latest.
    found: Dict[int, str] = {}
    page_number = 0
    last_page_number = 0
    while page_number <= last_page_number and found.keys() != wanted:
        if args.max_pages is not None and page_number >= args.max_pages:
            break
        page = toolkit.latest(page_number)
        last_page_number = -(-page["totalCount"] // 10) - 1
        for addition in page["latestAdditions"]:
            if addition["soulbreakId"] in wanted:
                found.setdefault(addition["soulbreakId"], addition["_id"])
        page_number += 1
        print(f"  page {page_number}/{last_page_number + 1}: {len(found)}/{len(wanted)} found")

    print(f"Found {len(found)} of {len(wanted)} on the toolkit")
    if args.dry_run:
        return

    to_fetch = sorted(found.items())[:args.limit]
    for i, (sb_id, requested_id) in enumerate(to_fetch, 1):
        details = parse_embedded(toolkit.soulbreak(requested_id))
        (args.output / f"{sb_id}.json").write_text(
            json.dumps(details, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"  [{i}/{len(to_fetch)}] {sb_id} {details.get('soulbreakName')}")
    print(f"✓ Wrote {len(to_fetch)} files to {args.output}")


if __name__ == "__main__":
    main()

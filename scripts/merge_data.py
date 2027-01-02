#!/usr/bin/env python3
"""
Convert the soul break details sheet into the site's data file.

Reads data/raw/item_details.csv (downloaded by fetch_sheets.py) and writes the
site's data into the ffrk-json submodule: data/json/all.json (the search index)
plus one data/json/sb/<id>.json per soul break. Rows are de-duplicated by ID,
keeping the last occurrence, matching the source spreadsheet's own precedence.
"""
import argparse
import json
import re
from parsing import SheetData, ELEMENT_SPLIT, ZSB, ASB, AASB, SASB, CASB, DASB, TASB, MASB, SoulBreak
from parsing.card_effects import load_cards, build_card_effects
from pathlib import Path
from typing import Dict


class Parser():
    sheet_data: SheetData
    def __init__(self, csv_dir):
        self.sheet_data = SheetData(csv_dir)

    def sb_details(self) -> Dict[str, SoulBreak]:
        sb_rows_by_char_tier_version: Dict[tuple[str, str, str], list[dict]] = {}
        for row in self.sheet_data.readers["sbs"]:
            id = row["ID"]
            elements_string = row["Element"]
            elements = re.split(ELEMENT_SPLIT, elements_string) if elements_string not in ["", "-"] else []
            sb = {
                "id": id,
                "image_url": f"https://dff.sp.mbga.jp/dff/static/lang/image/soulstrike/{id}/{id}_256.png",
                "character": row["Character"],
                "name": row["Name"],
                "name_jp": row["Name (JP)"],
                "tier": row["Tier"],
                "sb_version": row["SB Ver"],
                "realm": row["Realm"],
                "elements": elements,
                "type": row["Type"],
                "target": row["Target"],
                "lensable": row["Anima"] != "",
                "effects": row["Effects"],
                "verified": row["✓"] == "✓",
            }
            # A soul break's rows share its character, tier and version. Shared soul breaks all read "-", Shared
            # Shared: each is its own soul break, so its ID is the key.
            if sb["character"] == "-":
                key = ("-", sb["tier"], id)
            else:
                key = (sb["character"], sb["tier"], sb["sb_version"])
            sb_rows_by_char_tier_version.setdefault(key, []).append(sb)
        
        sbs: Dict[str, SoulBreak] = {}
        for (_, tier, _), sb_rows in sb_rows_by_char_tier_version.items():
            soul_break = self.sb_for_rows(tier, sb_rows)
            sbs[soul_break.id] = soul_break

        return sbs

    def sb_for_rows(self, tier, sb_rows) -> SoulBreak:
        match tier:
            case "ZSB":
                return ZSB(self.sheet_data, sb_rows)
            case "ASB":
                return ASB(self.sheet_data, sb_rows)
            case "AASB":
                return AASB(self.sheet_data, sb_rows)
            case "SASB":
                return SASB(self.sheet_data, sb_rows)
            case "CASB":
                return CASB(self.sheet_data, sb_rows)
            case "DASB":
                return DASB(self.sheet_data, sb_rows)
            case "TASB":
                return TASB(self.sheet_data, sb_rows)
            case "MASB":
                return MASB(self.sheet_data, sb_rows)
            case _:
                return SoulBreak(self.sheet_data, sb_rows)


def main():
    base_path = Path(__file__).parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input", type=Path,
        default=base_path / "data" / "raw",
        help="Data CSV dir (default: data/raw)",
    )
    parser.add_argument(
        "--output", type=Path,
        default=base_path / "data" / "json" / "all.json",
        help="Output JSON file (default: data/json/all.json)",
    )
    parser.add_argument(
        "--sb-dir", type=Path,
        default=base_path / "data" / "json" / "sb",
        help="Per-soul-break JSON dir, one <id>.json each (default: data/json/sb)",
    )
    parser.add_argument(
        "--cards", type=Path,
        default=base_path / "data" / "raw" / "cards.json",
        help="The ability parser's card data (just cards); used when present (default: data/raw/cards.json)",
    )
    args = parser.parse_args()

    print(f"Loading soul break details from {args.input}...")
    parser = Parser(args.input)
    sbs = parser.sb_details()
    print(f"  Loaded {len(sbs)} soul breaks")

    cards = load_cards(args.cards)
    items = []
    for sb in sbs.values():
        item = sb.encoded()
        # A status that something else grants is only a link from what it triggers back
        # to what leads to it: one compact map instead of a section each.
        links = {s["name"]: s["source"] for s in item["card_sections"] if s["kind"] == "status" and s["source"]}
        item["card_sections"] = [s for s in item["card_sections"] if not (s["kind"] == "status" and s["source"])]
        if links:
            item["card_links"] = links
        effects = build_card_effects(item, cards.get(item["id"]))
        if effects is not None:
            item["card_effects"] = effects
            # card_effects already carries what card_sections says, with the parser's bands
            item.pop("card_sections", None)
        items.append(item)
    if cards:
        print(f"  Card effects from the ability parser for {sum('card_effects' in i for i in items)} soul breaks")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump({"items": items}, f, indent=2, ensure_ascii=False)
    print(f"✓ Wrote {len(items)} items to {args.output}")

    # Per-SB files (full item each) for the detail page to load individually,
    # named by the item's primary id. Prune stale ids so the committed dir
    # tracks the current set.
    args.sb_dir.mkdir(parents=True, exist_ok=True)
    valid_ids = {item["id"] for item in items}
    for stale in args.sb_dir.glob("*.json"):
        if stale.stem not in valid_ids:
            stale.unlink()
    for item in items:
        (args.sb_dir / f"{item['id']}.json").write_text(
            json.dumps(item, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    print(f"✓ Wrote {len(sbs)} per-SB files to {args.sb_dir}")


if __name__ == "__main__":
    main()

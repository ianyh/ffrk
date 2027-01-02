"""
Split an FFRK battle response into one toolkit-format file per soul break.

A battle response lists, for each character, `soul_strikes` and one flat `abilities`
list covering all of them. The toolkit's files (data/raw/toolkit/<id>.json) hold a
single soul break and only its own abilities, which is what the ability parser reads.
An ability belongs to a soul break if the soul break mentions its id, or if another
ability that belongs to it does. The basic Attack is in every toolkit file.

Equipped abilities, and the stock ones the game gives the whole party, are dropped, except
the one an ESB swaps in for Attack (its arg4), which is often equipped too.
What's left over is mostly follow-ups triggered by a status, which the response doesn't
tie to a soul break. Those go in the `unassignedAbilities` of each of the character's
files, for a person to place; the ability parser ignores that key.

Legend materia are saved too, as data/raw/captured_lmr/<id>.json: the effect type and
args as the battle gives them. Names and descriptions are in the inventory CSVs.

Also runs on a saved response:
    python3 proxy/battle_capture.py battle.json [--output DIR]
"""
import argparse
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List

CAPTURED_DIR = Path(__file__).resolve().parent.parent / "data" / "raw" / "captured"
CAPTURED_LMR_DIR = CAPTURED_DIR.with_name("captured_lmr")
ATTACK_ID = "30151001"
ESB_ACTION_ID = "244"


def is_battle(data: Any) -> bool:
    battle = data.get("battle") if isinstance(data, dict) else None
    return isinstance(battle, dict) and any(
        isinstance(actor, dict) and actor.get("soul_strikes") for actor in actors(battle)
    )


def actors(battle: dict) -> List[dict]:
    """The party plus the roaming warrior / supporters."""
    found = []
    for side in ("buddy", "supporter"):
        value = battle.get(side) or []
        found.extend(value if isinstance(value, list) else [value])
    return found


def mentioned_ids(value: Any) -> set:
    # Ids sit in args, in lists, and inside strings such as "saIds: [50582]".
    return set(re.findall(r"\d+", json.dumps(value)))


def abilities_for(soul_strike: dict, abilities: Dict[str, dict]) -> set:
    found = {ATTACK_ID} & abilities.keys()
    queue = [soul_strike]
    while queue:
        new = (mentioned_ids(queue.pop()) & abilities.keys()) - found
        found |= new
        queue.extend(abilities[ability_id] for ability_id in new)
    return found


def ability_ids(actor: dict, key: str) -> set:
    return {str(a["ability_id"]) for a in actor.get(key) or [] if a.get("ability_id")}


def extract_soul_breaks(data: dict) -> Iterator[dict]:
    battle = data["battle"]
    summons = battle.get("ultimate_summon") or []
    party = [ability_ids(actor, "abilities") for actor in battle.get("buddy") or []]
    stock = set.intersection(*party) if len(party) > 1 else set()
    for actor in actors(battle):
        ignored = (stock | ability_ids(actor, "ability_panels")) - {ATTACK_ID}
        everything = {str(a["ability_id"]): a for a in actor.get("abilities") or []}
        abilities = {i: a for i, a in everything.items() if i not in ignored}
        soul_strikes = actor.get("soul_strikes") or []
        matches = [abilities_for(ss, abilities) for ss in soul_strikes]
        unassigned = abilities.keys() - set().union({ATTACK_ID}, *matches)
        for soul_strike, matched in zip(soul_strikes, matches):
            sb_id = int(soul_strike["ability_id"])
            if str(soul_strike.get("action_id")) == ESB_ACTION_ID:
                matched = matched | {str(soul_strike["options"].get("arg4"))}
            yield {
                "_id": f"captured-{sb_id}",
                "soulbreakId": sb_id,
                "soulbreakName": (soul_strike.get("options") or {}).get("name", ""),
                "friendCode": "",
                "soulbreakJson": soul_strike,
                "abilityJson": [a for i, a in everything.items() if i in matched],
                "guardianSummonJson": summons if isinstance(summons, list) else [summons],
                "lastChecked": int(time.time() * 1000),
                "unassignedAbilities": [a for i, a in abilities.items() if i in unassigned],
            }


def save_soul_breaks(data: dict, output: Path = CAPTURED_DIR) -> Dict[str, List[dict]]:
    """Write <id>.json files; a fuller earlier capture is not replaced by a thinner one."""
    output.mkdir(parents=True, exist_ok=True)
    result: Dict[str, List[dict]] = {"new": [], "updated": [], "kept": []}
    for entry in extract_soul_breaks(data):
        path = output / f"{entry['soulbreakId']}.json"
        status = "new"
        if path.exists():
            old = json.loads(path.read_text(encoding="utf-8"))
            status = "kept" if len(old["abilityJson"]) > len(entry["abilityJson"]) else "updated"
        if status != "kept":
            path.write_text(json.dumps(entry, indent=2, ensure_ascii=False), encoding="utf-8")
        result[status].append(entry)
    return result


def save_legend_materia(data: dict, output: Path = CAPTURED_LMR_DIR) -> List[int]:
    """Write <id>.json for each equipped legend materia; returns the ids not seen before."""
    output.mkdir(parents=True, exist_ok=True)
    new = []
    for actor in actors(data["battle"]):
        for materia in actor.get("materias") or []:
            # Legend materia ids are 201xxxxxx; record materia are 111/112xxxxxx.
            if not re.fullmatch(r"201\d{6}", str(materia["id"])):
                continue
            path = output / f"{materia['id']}.json"
            if not path.exists():
                new.append(int(materia["id"]))
            entry = {"legendMateriaId": int(materia["id"]), "buddyId": actor.get("id"), "materiaJson": materia}
            path.write_text(json.dumps(entry, indent=2, ensure_ascii=False), encoding="utf-8")
    return new


def describe(entry: dict) -> str:
    unassigned = len(entry["unassignedAbilities"])
    return (
        f"{entry['soulbreakId']} {entry['soulbreakName']} ({len(entry['abilityJson'])} abilities"
        + (f", {unassigned} unplaced for this character)" if unassigned else ")")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("battle", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, default=CAPTURED_DIR)
    parser.add_argument("--lmr-output", type=Path, default=CAPTURED_LMR_DIR)
    args = parser.parse_args()
    for path in args.battle:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not is_battle(data):
            print(f"{path}: not a battle response")
            continue
        for status, entries in save_soul_breaks(data, args.output).items():
            for e in entries:
                print(f"{status:8s}{describe(e)}")
        print(f"{len(save_legend_materia(data, args.lmr_output))} new legend materia")


if __name__ == "__main__":
    main()

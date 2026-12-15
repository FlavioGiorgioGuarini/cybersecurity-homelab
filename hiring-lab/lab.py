"""Run deterministic engineering portfolio projects using only the standard library."""
import argparse
import copy
import importlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PACKS = ("soc", "release", "operations", "studio")


def catalog():
    rows = []
    for pack in PACKS:
        path = ROOT / "packs" / pack / "catalog.json"
        for row in json.loads(path.read_text(encoding="utf-8")):
            rows.append({**row, "pack": pack})
    return sorted(rows, key=lambda item: item["id"])


def locate(rows, key):
    for row in rows:
        if key == row["slug"] or (key.isdecimal() and int(key) == row["id"]):
            return row
    raise ValueError(f"Unknown project {key!r}. Use 'list' to see available projects.")


def evaluate(row, payload):
    if not isinstance(payload, dict):
        raise ValueError("Project input must be a JSON object.")
    module = importlib.import_module(f"packs.{row['pack']}.projects")
    return getattr(module, row["function"])(payload)


def dump(value):
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)


def same(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def verify(rows):
    failures, count = [], 0
    for row in rows:
        for case, expected in (("sample", "expected"), ("edge", "edge_expected")):
            count += 1
            data = copy.deepcopy(row[case])
            try:
                result = evaluate(row, data)
                if not same(data, row[case]):
                    raise ValueError("input was mutated")
                if not isinstance(result, dict) or not same(result, row[expected]):
                    raise ValueError(f"expected {row[expected]!r}; got {result!r}")
            except Exception as error:
                failures.append(f"{row['id']:03} / {case}: {error}")
    for failure in failures:
        print(failure, file=sys.stderr)
    print(f"{count - len(failures)}/{count} scenarios passed across {len(rows)} projects.")
    return int(bool(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list", help="List IDs, English titles and Italian descriptions")
    listing.add_argument("--pack", choices=PACKS)
    for name in ("show", "run", "sample"):
        command = commands.add_parser(name)
        command.add_argument("project", help="Numeric ID or slug")
        if name != "show":
            group = command.add_mutually_exclusive_group()
            group.add_argument("--edge", action="store_true", help="Select the boundary fixture")
            if name == "run":
                group.add_argument("--input", help="Read a JSON object from a file, or '-' for stdin")
    check = commands.add_parser("verify", help="Compare actual and expected output for the fixtures")
    check.add_argument("project", nargs="?")
    args = parser.parse_args()
    try:
        rows = catalog()
        if args.command == "list":
            for row in rows:
                if args.pack is None or args.pack == row["pack"]:
                    print(f"{row['id']:03}  {row['title']}  |  {row['pitch']}")
            return 0
        if args.command == "verify":
            return verify([locate(rows, args.project)] if args.project else rows)
        row = locate(rows, args.project)
        if args.command == "show":
            print(dump(row))
            return 0
        payload = row["edge" if args.edge else "sample"]
        if args.command == "run" and args.input:
            raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
            payload = json.loads(raw)
        print(dump(payload if args.command == "sample" else evaluate(row, payload)))
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, ArithmeticError, OSError) as error:
        print(f"Cannot process project input: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

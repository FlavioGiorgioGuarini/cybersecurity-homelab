"""Small offline tools for game, creative asset and release pipelines."""
from collections import defaultdict, deque
import math
import unicodedata


def ending_routes(data):
    start = data["start"]
    paths = {start: []} if start in data["endings"] else {}
    queue = deque([(start, frozenset(data.get("flags", [])), [])])
    seen = set()
    by_scene = defaultdict(list)
    for route in data["routes"]:
        by_scene[route["from"]].append(route)
    while queue:
        scene, flags, path = queue.popleft()
        key = (scene, flags)
        if key in seen or scene in data["endings"]:
            continue
        seen.add(key)
        if len(seen) > 50000:
            raise ValueError("scenario exceeds 50,000 distinct states")
        for route in by_scene[scene]:
            if not flags.issuperset(route.get("requires", [])):
                continue
            target = route["to"]
            trail = path + [route["choice"]]
            enabled = (flags - set(route.get("clears", []))) | set(route.get("sets", []))
            if target in data["endings"]:
                paths.setdefault(target, trail)
            else:
                queue.append((target, enabled, trail))
    return {"shortest_choices": paths, "unreachable_endings": sorted(set(data["endings"]) - paths.keys())}


def binding_conflicts(data):
    by_key = defaultdict(set)
    for row in data["bindings"]:
        chord = "+".join(sorted(part.strip().casefold() for part in row["chord"].split("+")))
        by_key[(row["context"], chord)].add(row["action"])
    overlaps = [{"context": ctx, "chord": chord, "actions": sorted(actions)}
                for (ctx, chord), actions in sorted(by_key.items()) if len(actions) > 1]
    return {"conflicts": overlaps}


def atlas_shelves(data):
    size = data["width"], data["height"]
    if min(size) <= 0:
        raise ValueError("invalid atlas size")
    x = y = shelf = area = 0
    placements, rejected = [], []
    for sprite in data["sprites"]:
        w, h = sprite["w"], sprite["h"]
        if min(w, h) <= 0:
            raise ValueError("invalid sprite size")
        if w > size[0] or h > size[1]:
            rejected.append(sprite["id"])
            continue
        nx, ny, ns = (0, y + shelf, 0) if x + w > size[0] else (x, y, shelf)
        if ny + h > size[1]:
            rejected.append(sprite["id"])
            continue
        placements.append({"id": sprite["id"], "x": nx, "y": ny})
        x, y, shelf = nx + w, ny, max(ns, h)
        area += w*h
    return {"placements": placements, "rejected": rejected, "used_pixels": area}


def glyph_fallback(data):
    import unicodedata
    result = defaultdict(set)
    missing = set()
    for ch in unicodedata.normalize("NFC", data["text"]):
        if ch.isspace():
            continue
        for font in data["fonts"]:
            if any(lo <= ord(ch) <= hi for lo, hi in font["ranges"]):
                result[font["name"]].add(ch)
                break
        else:
            missing.add(ch)
    return {"by_font": {font: sorted(chars) for font, chars in result.items()}, "missing": sorted(missing)}


def credit_manifest(data):
    assets = data["assets"]
    credits, issues = defaultdict(list), []
    for key in sorted(set(data["used"])):
        if key not in assets:
            issues.append({"asset": key, "missing": ["record"]})
            continue
        record = assets[key]
        missing = [field for field in ("creator", "license", "source") if not record.get(field)]
        if missing:
            issues.append({"asset": key, "missing": missing})
        else:
            credits[(record["creator"], record["license"], record["source"])].append(key)
    return {"credits": [{"creator": who, "license": license_name, "source": url, "assets": ids}
                        for (who, license_name, url), ids in sorted(credits.items())], "incomplete": issues}


def archive_collisions(data):
    groups = defaultdict(set)
    for name in data["paths"]:
        normalized = name.replace(chr(92), "/")
        key = "/".join(unicodedata.normalize("NFC", p).casefold().rstrip(" .")
                       for p in normalized.split("/"))
        groups[key].add(name)
    return {"collisions": [{"key": key, "paths": sorted(paths)}
                           for key, paths in sorted(groups.items()) if len(paths) > 1]}


def save_upgrade(data):
    from copy import deepcopy
    record = deepcopy(data["save"])
    version = record["version"]
    if type(version) is not int or version not in (1, 2, 3):
        raise ValueError("supported save versions: 1, 2, 3")
    if version == 1:
        items = record.pop("items")
        if "inventory" in record:
            raise ValueError("ambiguous inventory fields")
        inventory = {}
        for item in items:
            inventory[item] = inventory.get(item, 0) + 1
        record.update(version=2, inventory=inventory)
    if record["version"] == 2:
        if "checkpoint" in record or "level" not in record:
            raise ValueError("ambiguous or missing level")
        record["checkpoint"] = {"scene": record.pop("level")}
        record["version"] = 3
    return {"save": record, "migrations": 3-version}


def stick_noise(data):
    values = [math.hypot(*pair) for pair in data["idle_xy"]]
    if not values or not 0 <= data["margin"] <= 1:
        raise ValueError("idle samples and margin in [0,1] required")
    peak = max(values)
    return {"samples": len(values), "peak_idle_radius": round(peak, 4),
            "deadzone_candidate": round(min(1.0, peak + data["margin"]), 4)}

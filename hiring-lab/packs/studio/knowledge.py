"""Analysis of Markdown runbooks, localized resources and time-zone handoffs."""
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
import re
from string import Formatter
from zoneinfo import ZoneInfo


_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_BACKTICKS = re.compile(r"`+")
_WIKILINK = re.compile(r"\[\[([^\[\]\n]+)\]\]")
_QUOTE_PREFIX = re.compile(r"^ {0,3}>[ \t]?")
_HEADING = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
_LIST_ITEM = re.compile(r"^ {0,3}(?:[-+*]|[0-9]{1,9}[.)])[ \t]+")
_THEMATIC_BREAK = re.compile(r"^ {0,3}(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$")


def _is_escaped(text, offset):
    start = offset
    while start > 0 and text[start - 1] == "\\":
        start -= 1
    return (offset - start) % 2 == 1


def _prose_blocks(body):
    """Yield paragraphs outside fenced blocks, preserving inline line breaks."""
    lines = []
    fence = None
    fence_indent = 0
    quote_depth = 0
    for line in body.splitlines():
        depth = 0
        while (fence is None or depth < quote_depth) and (prefix := _QUOTE_PREFIX.match(line)):
            line = line[prefix.end():]
            depth += 1
        if depth != quote_depth:
            if lines:
                yield "\n".join(lines)
                lines.clear()
            if depth < quote_depth:
                fence = None
            quote_depth = depth
        if fence and fence_indent and line.strip():
            if line.startswith(" " * fence_indent):
                line = line[fence_indent:]
            else:
                fence = None
        if fence:
            if marker := _FENCE.match(line):
                token, suffix = marker.groups()
                if token[0] == fence[0] and len(token) >= len(fence) and not suffix.strip():
                    fence = None
            continue
        list_item = _LIST_ITEM.match(line)
        indent = list_item.end() if list_item else 0
        marker = _FENCE.match(line[indent:])
        if marker and (marker[1][0] == "~" or "`" not in marker[2]):
            if lines:
                yield "\n".join(lines)
                lines.clear()
            fence = marker[1]
            fence_indent = indent
            continue
        heading = _HEADING.match(line)
        separator = not line.strip() or _THEMATIC_BREAK.fullmatch(line)
        if lines and (heading or list_item or separator):
            yield "\n".join(lines)
            lines.clear()
        if heading:
            yield line
        elif not separator:
            lines.append(line)
    if lines:
        yield "\n".join(lines)


def _outside_code_spans(text):
    """Yield prose segments outside inline spans with exact-length delimiters."""
    runs = list(_BACKTICKS.finditer(text))
    by_length = defaultdict(list)
    for run in runs:
        by_length[len(run[0])].append(run.start())
    visible_start = 0
    for run in runs:
        start, end = run.span()
        if start < visible_start:
            continue
        if _is_escaped(text, start):
            start += 1
        width = end - start
        candidates = by_length.get(width, ())
        match = bisect_right(candidates, start)
        if match == len(candidates):
            continue
        yield text[visible_start:start]
        visible_start = candidates[match] + width
    yield text[visible_start:]


def runbook_map(data):
    """Map wikilinks in Markdown notes with case-sensitive vault-relative paths."""
    notes = data["notes"]
    root = data["start"]
    if root not in notes:
        raise ValueError("start must name an existing note")
    stems = defaultdict(list)
    for path in sorted(notes):
        stems[PurePosixPath(path).stem].append(path)
    edges, missing, ambiguous = defaultdict(set), [], []
    for path, body in sorted(notes.items()):
        for paragraph in _prose_blocks(body):
            for segment in _outside_code_spans(paragraph):
                for link in _WIKILINK.finditer(segment):
                    if _is_escaped(segment, link.start()):
                        continue
                    ref = link[1].split("|", 1)[0].split("#", 1)[0].strip().removesuffix(".md")
                    if not ref:
                        continue
                    if "/" in ref:
                        target = PurePosixPath(ref.lstrip("/"))
                        exact = f"{target}.md"
                        matches = [exact] if ".." not in target.parts and exact in notes else []
                    else:
                        matches = stems.get(ref, [])
                    record = {"from": path, "target": ref}
                    if len(matches) == 1:
                        edges[path].add(matches[0])
                    elif matches:
                        ambiguous.append({**record, "candidates": matches})
                    else:
                        missing.append(record)
    reached, pending = {root}, deque([root])
    while pending:
        for target in edges[pending.popleft()] - reached:
            reached.add(target)
            pending.append(target)
    return {"reachable": sorted(reached), "unreachable": sorted(set(notes) - reached),
            "missing": missing, "ambiguous": ambiguous}


def translation_contract(data):
    base, target = data["base"], data["target"]
    formatter = Formatter()

    def fields(value):
        result = Counter()
        for _, name, spec, _ in formatter.parse(value):
            if name is not None:
                result[name] += 1
                if spec:
                    result.update(fields(spec))
        return result

    mismatches = []
    for key in sorted(base.keys() & target.keys()):
        left, right = fields(base[key]), fields(target[key])
        if left != right:
            mismatches.append({"key": key, "missing": sorted((left-right).elements()),
                               "extra": sorted((right-left).elements())})
    return {"missing_keys": sorted(base.keys()-target.keys()), "extra_keys": sorted(target.keys()-base.keys()),
            "field_changes": mismatches}


def handoff_slots(data):
    start = datetime.fromisoformat(data["start"])
    end = datetime.fromisoformat(data["end"])
    minutes = data["minutes"]
    if start.utcoffset() is None or end.utcoffset() is None or minutes <= 0 or end <= start:
        raise ValueError("provide an offset-aware interval and positive slot length")
    start, end = start.astimezone(timezone.utc), end.astimezone(timezone.utc)
    if (end - start).days > 31 or not data["teams"]:
        raise ValueError("supply teams and a window of at most 31 days")
    if start.second or start.microsecond:
        raise ValueError("slots start on whole minutes")
    teams = [(ZoneInfo(t["zone"]), t) for t in data["teams"]]
    slots = []
    step = timedelta(minutes=minutes)
    while start + step <= end:
        available = True
        for n in range(minutes):
            for zone, team in teams:
                local = (start + timedelta(minutes=n)).astimezone(zone)
                clock = local.strftime("%H:%M")
                if local.weekday() not in team["weekdays"] or not (team["opens"] <= clock < team["closes"]):
                    available = False
                    break
            if not available:
                break
        if available:
            slots.append(start.isoformat(timespec="minutes"))
        start += step
    return {"available_utc": slots}


def locale_chain(data):
    available = {tag.casefold(): tag for tag in data["available"]}
    for requested in data["preferences"]:
        tag = requested.casefold().replace("_", "-")
        while tag:
            if tag in available:
                return {"locale": available[tag], "matched": requested}
            tag = tag.rpartition("-")[0]
    default = data["default"]
    if default.casefold() not in available:
        raise ValueError("default must be available")
    return {"locale": available[default.casefold()], "matched": None}


def glossary_coverage(data):
    import unicodedata
    def tokens(value):
        return re.findall(r"\w+", unicodedata.normalize("NFC", value).casefold())
    index = {key: tokens(value) for key, value in data["documents"].items()}
    coverage = {}
    for term in data["terms"]:
        phrase = tokens(term)
        if not phrase:
            raise ValueError("terms must contain words")
        coverage[term] = sorted(name for name, words in index.items() if any(
            words[i:i + len(phrase)] == phrase for i in range(len(words) - len(phrase) + 1)))
    return {"coverage": coverage, "unused": sorted(term for term, matches in coverage.items() if not matches)}


def decision_history(data):
    """Follow each architecture decision to its current successor or record the issue."""
    successors = data["superseded_by"]
    current, broken, cycles = {}, {}, {}
    for key in sorted(successors):
        path = []
        seen = {}
        cursor = key
        while cursor in successors and cursor not in seen and successors[cursor] is not None:
            seen[cursor] = len(path)
            path.append(cursor)
            cursor = successors[cursor]
        if cursor not in successors:
            broken[key] = cursor
        elif cursor in seen:
            cycles[key] = sorted(path[seen[cursor]:])
        else:
            current[key] = cursor
    return {"current": current, "dangling_successor": broken, "cycle": cycles}

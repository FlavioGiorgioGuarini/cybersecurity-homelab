"""Media pipeline measurements. Integer frame and sample ranges are half open."""
from collections import defaultdict
from fractions import Fraction
import math


def buffer_view_map(data):
    sizes = data["buffers"]
    if any(type(size) is not int or size < 0 for size in sizes):
        raise ValueError("Buffer lengths must be nonnegative integer byte counts")
    boundaries, invalid = defaultdict(lambda: defaultdict(int)), []
    for view in data["views"]:
        index, start, size = view["buffer"], view.get("byteOffset", 0), view["byteLength"]
        if not (
            all(type(value) is int for value in (index, start, size))
            and 0 <= index < len(sizes) and start >= 0 and size > 0 and start + size <= sizes[index]
        ):
            invalid.append(view["id"])
        else:
            boundaries[index][start] += 1
            boundaries[index][start + size] -= 1
    used, overlap = [], []
    for index in range(len(sizes)):
        previous, active, unique, shared = 0, 0, 0, 0
        for position, delta in sorted(boundaries[index].items()):
            width = position - previous
            if active:
                unique += width
            if active > 1:
                shared += width
            active += delta
            previous = position
        used.append(unique)
        overlap.append(shared)
    return {"outside_buffer": sorted(invalid), "covered_bytes": used, "shared_reference_bytes": overlap,
            "unreferenced_bytes": [size - count for size, count in zip(sizes, used)]}


def cue_clock(data):
    frame_rate = Fraction(data["fps"])
    sample_rate = data["sample_rate"]
    if frame_rate <= 0 or sample_rate <= 0:
        raise ValueError("rates must be positive")
    result = []
    for cue in data["cues"]:
        if cue["frame"] < 0:
            raise ValueError("frame must be nonnegative")
        exact = cue["frame"] * sample_rate / frame_rate
        nearest = math.floor(exact + Fraction(1, 2))
        result.append({"id": cue["id"], "sample": nearest, "rounding_samples": str(nearest - exact)})
    return {"cues": result}


def caption_pace(data):
    from decimal import Decimal
    previous_end, overlapping, fast = None, [], []
    for cue in sorted(data["cues"], key=lambda x: (x["start_ms"], x["end_ms"], x["id"])):
        start, end = cue["start_ms"], cue["end_ms"]
        if start < 0 or end <= start:
            raise ValueError("cue duration must be positive")
        if previous_end is not None and start < previous_end:
            overlapping.append(cue["id"])
        previous_end = max(end, previous_end or 0)
        text = " ".join(cue["text"].split())
        if len(text) * 1000 > Decimal(str(data["max_chars_s"])) * (end - start):
            fast.append(cue["id"])
    return {"overlapping_cues": overlapping, "above_reading_rate": fast}


def peak_report(data):
    channels = data["channels"]
    if not channels or len({len(samples) for samples in channels.values()}) != 1:
        raise ValueError("aligned channel arrays required")
    report = {}
    for name, samples in channels.items():
        if any(not math.isfinite(v) for v in samples):
            raise ValueError("sample must be finite")
        peak = max(map(abs, samples), default=0)
        clipped = [i for i, value in enumerate(samples) if abs(value) >= 1]
        report[name] = {"peak_dbfs": round(20 * math.log10(peak), 2) if peak else None,
                        "at_full_scale": clipped}
    return {"channels": report}


def zine_imposition(data):
    pages = data["pages"]
    if not isinstance(pages, int) or not 1 <= pages <= 5000:
        raise ValueError("pages must be between 1 and 5000")
    padded = (pages + 3) // 4 * 4
    def face(*numbers):
        return [number if number <= pages else None for number in numbers]
    sheets = [{"front": face(padded - 2*i, 1 + 2*i), "back": face(2 + 2*i, padded - 1 - 2*i)}
              for i in range(padded // 4)]
    return {"blanks": padded - pages, "sheets_outside_first": sheets}


def frame_continuity(data):
    lo, hi = data["first"], data["last"]
    if hi < lo:
        raise ValueError("frame bounds reversed")
    from collections import Counter
    counts = Counter(data["frames"])
    present = sorted(n for n in counts if lo <= n <= hi)
    missing = []
    cursor = lo
    for n in present:
        if cursor < n:
            missing.append([cursor, n-1])
        cursor = n + 1
    if cursor <= hi:
        missing.append([cursor, hi])
    return {"missing_ranges": missing, "duplicates": sorted(n for n, count in counts.items() if count > 1),
            "outside": sorted(n for n in counts if n < lo or n > hi)}


def edit_conform(data):
    cursor, events = data.get("timeline_start", 0), []
    start = cursor
    for cut in data["cuts"]:
        head, tail, clip = cut["in"], cut["out"], cut["clip"]
        if not 0 <= head < tail <= data["lengths"][clip]:
            raise ValueError(f"trim outside clip {clip}")
        end = cursor + tail - head
        events.append({"clip": clip, "source": [head, tail], "record": [cursor, end]})
        cursor = end
    return {"duration_frames": cursor - start, "events": events}

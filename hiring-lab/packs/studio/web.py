"""Audits and allocation policies for small storefronts."""
from collections import defaultdict
from html.parser import HTMLParser
import re


def contrast_pairs(data):
    def luminance(value):
        if not re.fullmatch(r"#[a-fA-F0-9]{6}", value):
            raise ValueError("use an opaque #RRGGBB colour")
        values = [int(value[i:i+2], 16)/255 for i in (1, 3, 5)]
        linear = [c/12.92 if c <= 0.04045 else ((c+0.055)/1.055)**2.4 for c in values]
        return sum(weight*c for weight, c in zip((0.2126, 0.7152, 0.0722), linear))
    result = []
    for pair in data["pairs"]:
        dark, light = sorted([luminance(pair["foreground"]), luminance(pair["background"])])
        ratio = (light+0.05)/(dark+0.05)
        result.append({"id": pair["id"], "ratio": round(ratio, 3), "meets_target": ratio >= data["target"]})
    return {"pairs": result}


def form_labels(data):
    class Reader(HTMLParser):
        def __init__(self):
            super().__init__()
            self.controls, self.labels, self.active = [], set(), []
        def handle_starttag(self, tag, attrs):
            props = dict(attrs)
            if tag == "label":
                self.active.append({"for": props.get("for"), "text": "", "controls": []})
            if tag in ("input", "textarea", "select"):
                if tag == "input" and props.get("type", "text").lower() in ("hidden", "submit", "button", "image", "reset"):
                    return
                index = len(self.controls)
                self.controls.append((props.get("id"), bool((props.get("aria-label") or "").strip())))
                if self.active and self.active[-1]["for"] is None:
                    self.active[-1]["controls"].append(index)
        def handle_data(self, data):
            if self.active:
                self.active[-1]["text"] += data
        def handle_endtag(self, tag):
            if tag == "label" and self.active:
                label = self.active.pop()
                if label["text"].strip():
                    if label["for"]:
                        self.labels.add(label["for"])
                    elif label["controls"]:
                        self.labels.add(label["controls"][0])
    reader = Reader()
    reader.feed(data["html"])
    reader.close()
    missing = [name or f"control-{i+1}" for i, (name, aria) in enumerate(reader.controls)
               if not aria and name not in reader.labels and i not in reader.labels]
    return {"inspected": len(reader.controls), "needs_label_review": missing}


def discount_split(data):
    values, discount = data["lines"], data["discount_cents"]
    if any(type(n) is not int or n < 0 for n in values.values()) or type(discount) is not int:
        raise ValueError("line values and discount must be integer cents")
    total = sum(values.values())
    if not 0 <= discount <= total:
        raise ValueError("discount outside basket value")
    parts = {key: divmod(price*discount, total) if total else (0, 0) for key, price in values.items()}
    amounts = {key: q for key, (q, _) in parts.items()}
    leftover = discount - sum(amounts.values())
    for key in sorted(parts, key=lambda k: (-parts[k][1], k))[:leftover]:
        amounts[key] += 1
    return {"discount_by_line": amounts, "net_cents": total-discount}


def loyalty_replay(data):
    every, stamps, redeemed = data["threshold"], 0, 0
    if type(every) is not int or every <= 0:
        raise ValueError("threshold must be a positive integer")
    seen, rejected = {}, []
    for event in data["events"]:
        key, kind, qty = event["id"], event["kind"], event["qty"]
        if type(qty) is not int or qty <= 0 or kind not in ("earn", "redeem"):
            raise ValueError("invalid loyalty event")
        if key in seen:
            if seen[key] != (kind, qty):
                raise ValueError(f"conflicting duplicate event {key}")
            continue
        seen[key] = (kind, qty)
        if kind == "earn":
            stamps += qty
        elif stamps >= qty*every:
            stamps -= qty*every
            redeemed += qty
        else:
            rejected.append(key)
    return {"stamps": stamps, "available_rewards": stamps//every, "redeemed": redeemed, "rejected": rejected}

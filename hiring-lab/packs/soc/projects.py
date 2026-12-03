"""Offline analysis of synthetic security records."""

from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from fractions import Fraction
from ipaddress import ip_address, ip_network
import json
from operator import itemgetter
import re
from string import hexdigits


def _timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("Timestamp must include a UTC offset")
    return parsed.astimezone(timezone.utc)


def _utc_text(value):
    return value.isoformat().replace("+00:00", "Z")


def _positive(value, name):
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _domain(value):
    return value.strip().rstrip(".").lower()


def _image_name(value):
    return value.replace("\\", "/").rsplit("/", 1)[-1].casefold()


def _sha256(value):
    return isinstance(value, str) and len(value) == 64 and all(char in hexdigits for char in value)


def authentication_timeline(data):
    """Find recent failures linked to each success by its account or source."""
    window = timedelta(seconds=_positive(data["window_seconds"], "window_seconds"))
    minimum = _positive(data["min_failures"], "min_failures")
    event_ids = set()
    failures_by_account = defaultdict(list)
    failures_by_source = defaultdict(list)
    successes = []
    for event in data["events"]:
        event_id = event["id"]
        if any(not isinstance(event[field], str) or not event[field].strip() for field in ("id", "account", "source")):
            raise ValueError("Authentication events require nonempty id, account and source strings")
        if event_id in event_ids:
            raise ValueError(f"Duplicate authentication event ID: {event_id}")
        event_ids.add(event_id)
        event_ref = (_timestamp(event["time"]), event_id, event)
        if event["outcome"] == "failure":
            failures_by_account[event["account"]].append(event_ref)
            failures_by_source[event["source"]].append(event_ref)
        elif event["outcome"] == "success":
            successes.append(event_ref)
        else:
            raise ValueError(f"Unknown authentication outcome for {event_id}")

    for index in (failures_by_account, failures_by_source):
        for candidates in index.values():
            candidates.sort()

    correlations = []
    event_time = itemgetter(0)
    for time, event_id, event in sorted(successes):
        account = event["account"]
        source = event["source"]
        earliest = time - window
        linked = {}
        for candidates in (failures_by_account.get(account, ()), failures_by_source.get(source, ())):
            start = bisect_left(candidates, earliest, key=event_time)
            stop = bisect_left(candidates, time, lo=start, key=event_time)
            for failure in candidates[start:stop]:
                linked[failure[1]] = failure
        if len(linked) < minimum:
            continue
        ordered = sorted(linked.values())
        correlations.append({
            "success_id": event_id,
            "success_time": _utc_text(time),
            "account": account,
            "source": source,
            "first_failure_time": _utc_text(ordered[0][0]),
            "failure_ids": [failed_id for _, failed_id, _ in ordered],
            "distinct_failure_sources": len({failure["source"] for _, _, failure in ordered}),
            "distinct_failure_accounts": len({failure["account"] for _, _, failure in ordered}),
        })
    conclusion = "preceding_failures_share_account_or_source" if correlations else "no_success_met_threshold"
    return {
        "window_seconds": data["window_seconds"],
        "min_failures": minimum,
        "successes_reviewed": len(successes),
        "correlations": correlations,
        "observed": conclusion,
        "compromise_assessment": "undetermined_from_authentication_events",
    }


def find_dormant_accounts(data):
    """List enabled accounts with old or absent activity data."""
    as_of = date.fromisoformat(data["as_of"])
    threshold = _positive(data["inactive_days"], "inactive_days")
    review = []
    for row in sorted(data["accounts"], key=lambda account: account["account"]):
        if not row["enabled"]:
            continue
        last_seen = row.get("last_seen")
        if last_seen is None:
            review.append({"account": row["account"], "age_days": None, "reason": "activity_unknown"})
            continue
        age = (as_of - date.fromisoformat(last_seen)).days
        if age < 0:
            review.append({"account": row["account"], "age_days": age, "reason": "future_activity_date"})
        elif age >= threshold:
            review.append({"account": row["account"], "age_days": age, "reason": "inactivity_threshold_met"})
    return {"as_of": data["as_of"], "inactive_days": threshold, "review": review}


def review_mail_authentication(data):
    """Compare trusted gateway results with locally calculated strict alignment."""
    from_domain = _domain(data["from_domain"])
    if not from_domain:
        raise ValueError("from_domain must contain a domain")
    methods = {}
    for method in ("spf", "dkim"):
        result = data.get(method)
        if result is None:
            methods[method] = "unknown"
        elif result["result"] != "pass":
            methods[method] = "no_pass_recorded"
        elif not result.get("domain"):
            methods[method] = "unknown"
        elif _domain(result["domain"]) == from_domain:
            methods[method] = "aligned_pass"
        else:
            methods[method] = "unaligned_pass"
    dmarc = data.get("dmarc", "unknown")
    if "aligned_pass" in methods.values():
        review = "compare_gateway_policy" if dmarc == "fail" else "aligned_authentication_observed"
    elif "unknown" in methods.values():
        review = "incomplete_authentication_evidence"
    elif dmarc == "pass":
        review = "compare_gateway_policy"
    else:
        review = "no_strict_alignment_observed"
    return {"from_domain": from_domain, **methods, "gateway_dmarc": dmarc, "review": review}


def review_process_lineage(data):
    """Match configured parent and child image pairs in a process snapshot."""
    by_process = {(row["host"], row["pid"]): row for row in data["processes"]}
    rules = defaultdict(list)
    for rule in data["rules"]:
        rules[(_image_name(rule["parent"]), _image_name(rule["child"]))].append(rule["id"])
    findings = []
    unresolved = []
    for (host, pid), child in sorted(by_process.items()):
        parent_pid = child["parent_pid"]
        if not parent_pid:
            continue
        parent = by_process.get((host, parent_pid))
        if parent is None:
            unresolved.append({"host": host, "pid": pid, "parent_pid": parent_pid})
            continue
        pair = (_image_name(parent["image"]), _image_name(child["image"]))
        for rule_id in sorted(rules.get(pair, ())):
            findings.append({
                "rule_id": rule_id, "host": host, "parent_pid": parent_pid, "pid": pid,
                "parent_image": pair[0], "child_image": pair[1],
            })
    return {"findings": findings, "unresolved_parents": unresolved}


def summarize_dns_errors(data):
    """Find clients with sufficiently frequent NXDOMAIN responses."""
    minimum = _positive(data["min_queries"], "min_queries")
    threshold = data["nxdomain_percent"]
    if not 0 <= threshold <= 100:
        raise ValueError("nxdomain_percent must be between 0 and 100")
    queries = Counter()
    failures = Counter()
    failed_names = defaultdict(set)
    for row in data["queries"]:
        client = row["client"]
        queries[client] += 1
        if row["rcode"].upper() == "NXDOMAIN":
            failures[client] += 1
            failed_names[client].add(_domain(row["name"]))
    findings = []
    for client, total in sorted(queries.items()):
        count = failures[client]
        if total >= minimum and count * 100 >= threshold * total:
            findings.append({
                "client": client, "queries": total, "nxdomain": count,
                "nxdomain_percent": round(count * 100 / total, 2),
                "distinct_failed_names": len(failed_names[client]),
            })
    return {"clients_reviewed": len(queries), "findings": findings}


def review_egress_volume(data):
    """Total outbound bytes from declared internal address ranges."""
    networks = [ip_network(network) for network in data["internal_networks"]]
    threshold = _positive(data["byte_threshold"], "byte_threshold")
    bytes_by_source = Counter()
    destinations = defaultdict(set)
    for row in data["flows"]:
        source, destination = ip_address(row["source"]), ip_address(row["destination"])
        size = row["bytes"]
        if type(size) is not int or size < 0:
            raise ValueError("Flow bytes must be a nonnegative integer")
        if any(source in network for network in networks) and not any(destination in network for network in networks):
            bytes_by_source[str(source)] += size
            destinations[str(source)].add(str(destination))
    findings = [
        {"source": source, "outbound_bytes": size, "distinct_destinations": len(destinations[source])}
        for source, size in sorted(bytes_by_source.items(), key=lambda entry: (-entry[1], entry[0]))
        if size >= threshold
    ]
    return {"byte_threshold": threshold, "findings": findings}


def review_http_error_regressions(data):
    """Compare observed 5xx rates for routes with enough traffic in both windows."""
    minimum = _positive(data["min_requests"], "min_requests")
    threshold = Fraction(str(data["increase_percentage_points"]))
    if not 0 < threshold <= 100:
        raise ValueError("increase_percentage_points must be above 0 and at most 100")
    windows = []
    for name in ("baseline", "current"):
        totals = Counter()
        errors = Counter()
        for row in data[name]:
            totals[row["route"]] += 1
            if 500 <= row["status"] < 600:
                errors[row["route"]] += 1
        windows.append((totals, errors))
    (before_total, before_error), (after_total, after_error) = windows
    findings = []
    insufficient = []
    for route, total in sorted(after_total.items()):
        if min(before_total[route], total) < minimum:
            insufficient.append(route)
            continue
        old_rate = Fraction(before_error[route] * 100, before_total[route])
        new_rate = Fraction(after_error[route] * 100, total)
        if new_rate - old_rate >= threshold:
            findings.append({
                "route": route, "baseline_5xx_percent": round(float(old_rate), 2),
                "current_5xx_percent": round(float(new_rate), 2),
                "increase_percentage_points": round(float(new_rate - old_rate), 2),
            })
    return {"findings": findings, "insufficient_routes": insufficient}


def assess_heartbeat_coverage(data):
    """Compare reporting host heartbeats to the expected inventory."""
    as_of = _timestamp(data["as_of"])
    gap = _positive(data["max_gap_seconds"], "max_gap_seconds")
    latest = {}
    future = set()
    for heartbeat in data["heartbeats"]:
        host, observed = heartbeat["host"], _timestamp(heartbeat["time"])
        if observed > as_of:
            future.add(host)
        elif host not in latest or observed > latest[host]:
            latest[host] = observed
    coverage = []
    expected = set(data["expected_hosts"])
    for host in sorted(expected):
        age = (as_of - latest[host]).total_seconds() if host in latest else None
        if age is None:
            state = "missing"
        elif age > gap:
            state = "stale"
        else:
            state = "current"
        coverage.append({"host": host, "state": state, "age_seconds": age})
    return {"hosts": coverage, "future_heartbeat_hosts": sorted(future & expected)}


def compare_scheduled_tasks(data):
    """Compare scheduled task metadata across snapshots."""
    expected = {(row["host"], row["name"]): row for row in data["baseline"]}
    observed = {(row["host"], row["name"]): row for row in data["observed"]}
    changes = []
    for host, name in sorted(expected.keys() | observed.keys()):
        before, after = expected.get((host, name)), observed.get((host, name))
        if before is None:
            changes.append({"host": host, "name": name, "change": "added"})
        elif after is None:
            changes.append({"host": host, "name": name, "change": "removed"})
        else:
            fields = [field for field in ("executable", "principal", "trigger") if before[field] != after[field]]
            if fields:
                changes.append({"host": host, "name": name, "change": "modified", "fields": fields})
    return {"changes": changes}


def match_inventory_hashes(data):
    """Match existing SHA-256 inventory values against supplied indicator labels."""
    indicators = defaultdict(set)
    for row in data["indicators"]:
        if not _sha256(row["sha256"]):
            raise ValueError("Indicator SHA-256 must contain exactly 64 hexadecimal characters")
        indicators[row["sha256"].lower()].add(row["label"])
    matches = []
    invalid = []
    for row in sorted(data["inventory"], key=lambda file: (file["host"], file["path"])):
        location = {"host": row["host"], "path": row["path"]}
        if not _sha256(row["sha256"]):
            invalid.append(location)
        elif row["sha256"].lower() in indicators:
            digest = row["sha256"].lower()
            matches.append({**location, "sha256": digest, "labels": sorted(indicators[digest])})
    return {"matches": matches, "invalid_inventory": invalid}


def classify_network_addresses(data):
    """Label addresses using the most specific configured CIDR match."""
    rules = {}
    for row in data["ranges"]:
        network = ip_network(row["cidr"])
        if network in rules and rules[network] != row["label"]:
            raise ValueError(f"Conflicting labels for {network}")
        rules[network] = row["label"]
    by_specificity = sorted(rules, key=lambda network: -network.prefixlen)
    addresses = []
    for address in map(ip_address, data["addresses"]):
        match = next((network for network in by_specificity if address in network), None)
        addresses.append({
            "address": str(address),
            "range": str(match) if match is not None else None,
            "label": rules.get(match, "unclassified"),
        })
    return {"addresses": addresses}


def review_certificate_expiry(data):
    """Assess expiry of certificates in a provided inventory export."""
    today = date.fromisoformat(data["as_of"])
    horizon = _positive(data["due_within_days"], "due_within_days")
    certificates = []
    for row in sorted(data["certificates"], key=lambda cert: cert["endpoint"]):
        not_after = row.get("not_after")
        remaining = (date.fromisoformat(not_after) - today).days if not_after else None
        if remaining is None:
            state = "unknown"
        elif remaining < 0:
            state = "expired"
        elif remaining <= horizon:
            state = "due"
        else:
            state = "current"
        certificates.append({"endpoint": row["endpoint"], "days_remaining": remaining, "state": state})
    return {"as_of": data["as_of"], "certificates": certificates}


def review_public_bucket_grants(data):
    """Review recorded broad principals and their recorded public access block."""
    findings = []
    for row in sorted(data["buckets"], key=lambda bucket: bucket["name"]):
        grants = {
            (grant["principal"], grant["permission"]) for grant in row["grants"]
            if grant["principal"] in {"all_users", "authenticated_users"}
        }
        if not grants:
            continue
        block = row.get("public_access_block")
        if block is True:
            state = "block_recorded"
        elif block is False:
            state = "no_block_recorded"
        else:
            state = "block_status_unknown"
        findings.append({
            "bucket": row["name"],
            "state": state,
            "grants": [{"principal": principal, "permission": permission} for principal, permission in sorted(grants)],
        })
    return {"findings": findings}


def compare_role_grants(data):
    """Report added and removed role, resource, action combinations."""
    expected = {(row["role"], row["resource"], row["action"]) for row in data["expected_grants"]}
    observed = {(row["role"], row["resource"], row["action"]) for row in data["observed_grants"]}
    return {
        "added": [{"role": role, "resource": resource, "action": action} for role, resource, action in sorted(observed - expected)],
        "removed": [{"role": role, "resource": resource, "action": action} for role, resource, action in sorted(expected - observed)],
    }


def prioritize_vulnerability_backlog(data):
    """Rank existing findings by supplied exploitation and exposure metadata."""
    findings = []
    for row in data["findings"]:
        severity = row["severity"]
        if not 0 <= severity <= 10:
            raise ValueError("Severity must be between 0 and 10")
        known = row["known_exploited"]
        external = row["external"]
        reasons = []
        if known:
            reasons.append("known_exploitation_recorded")
        if external:
            reasons.append("external_asset")
        if severity >= 9:
            reasons.append("critical_severity")
        elif severity >= 7:
            reasons.append("high_severity")
        if known and external:
            priority = "P1"
        elif known or (severity >= 9 and external):
            priority = "P2"
        elif severity >= 7:
            priority = "P3"
        else:
            priority = "P4"
        findings.append({"id": row["id"], "severity": severity, "priority": priority, "reasons": reasons})
    findings.sort(key=lambda finding: (finding["priority"], -finding["severity"], finding["id"]))
    return {"findings": findings}


def compare_component_inventories(data):
    """Compare sets of installed versions for each ecosystem and package."""
    inventories = []
    for name in ("before", "after"):
        versions = defaultdict(set)
        for row in data[name]:
            versions[(row["ecosystem"], row["package"])].add(row["version"])
        inventories.append(versions)
    before, after = inventories
    changes = []
    for ecosystem, package in sorted(before.keys() | after.keys()):
        key = ecosystem, package
        old_versions, new_versions = before.get(key, set()), after.get(key, set())
        if old_versions != new_versions:
            changes.append({
                "ecosystem": ecosystem, "package": package,
                "added_versions": sorted(new_versions - old_versions),
                "removed_versions": sorted(old_versions - new_versions),
            })
    return {"changes": changes}


def normalize_json_logs(data):
    """Normalize typed records from a defined JSON Lines export."""
    severity = {"debug": "debug", "info": "info", "warn": "warning", "warning": "warning", "error": "error"}
    events = []
    rejected = []
    for number, line in enumerate(data["lines"], 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            rejected.append({"line": number, "reason": "invalid_json"})
            continue
        keys = ("time", "level", "service", "event")
        if not isinstance(row, dict) or any(not isinstance(row.get(key), str) or not row[key].strip() for key in keys):
            rejected.append({"line": number, "reason": "missing_or_invalid_field"})
            continue
        try:
            timestamp = _timestamp(row["time"])
        except ValueError:
            rejected.append({"line": number, "reason": "invalid_timestamp"})
            continue
        level = severity.get(row["level"].strip().lower())
        if level is None:
            rejected.append({"line": number, "reason": "unknown_level"})
            continue
        events.append({"timestamp": _utc_text(timestamp), "severity": level, "service": row["service"], "event": row["event"]})
    return {"events": events, "rejected": rejected}


def group_repeated_alerts(data):
    """Group same rule and entity alerts within a gap from the preceding event."""
    gap = timedelta(seconds=_positive(data["gap_seconds"], "gap_seconds"))
    alerts = defaultdict(list)
    ids = set()
    for row in data["alerts"]:
        if row["id"] in ids:
            raise ValueError(f"Duplicate alert ID: {row['id']}")
        ids.add(row["id"])
        alerts[(row["rule"], row["entity"])].append((_timestamp(row["time"]), row["id"]))
    groups = []
    for (rule, entity), events in sorted(alerts.items()):
        previous = None
        for time, alert_id in sorted(events):
            if previous is None or time - previous > gap:
                group = {
                    "rule": rule, "entity": entity, "first_seen": _utc_text(time),
                    "last_seen": _utc_text(time), "alert_ids": [],
                }
                groups.append(group)
            group["last_seen"] = _utc_text(time)
            group["alert_ids"].append(alert_id)
            previous = time
    return {"input_count": len(ids), "group_count": len(groups), "groups": groups}


def merge_active_indicators(data):
    """Normalize indicators, drop expired entries and retain active provenance."""
    as_of = date.fromisoformat(data["as_of"])
    active = {}
    expired = 0
    invalid = 0
    for row in data["entries"]:
        kind, value = row["kind"], row["value"]
        try:
            expires = date.fromisoformat(row["expires"])
            if kind == "ip":
                normalized = str(ip_address(value))
            elif kind == "sha256" and _sha256(value):
                normalized = value.lower()
            elif kind == "domain":
                normalized = _domain(value)
                valid_label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                if len(normalized) > 253 or not all(re.fullmatch(valid_label, label) for label in normalized.split(".")):
                    raise ValueError("Invalid indicator domain")
            else:
                raise ValueError("Unsupported indicator kind or value")
        except (AttributeError, TypeError, ValueError):
            invalid += 1
            continue
        if expires < as_of:
            expired += 1
            continue
        key = kind, normalized
        if key not in active:
            active[key] = (expires, {row["source"]})
        else:
            prior_expiry, sources = active[key]
            sources.add(row["source"])
            active[key] = (max(prior_expiry, expires), sources)
    indicators = [
        {"kind": kind, "value": value, "expires": expiry.isoformat(), "sources": sorted(sources)}
        for (kind, value), (expiry, sources) in sorted(active.items())
    ]
    return {"indicators": indicators, "expired_entries": expired, "invalid_entries": invalid}


def measure_detection_quality(data):
    """Calculate a confusion matrix, precision and recall from labeled fixtures."""
    counts = {"true_positive": 0, "false_positive": 0, "true_negative": 0, "false_negative": 0}
    for row in data["observations"]:
        truth, fired = row["actual_positive"], row["alert_fired"]
        if type(truth) is not bool or type(fired) is not bool:
            raise ValueError("Detection observations require boolean labels and decisions")
        agreement = "true" if truth == fired else "false"
        reported = "positive" if fired else "negative"
        counts[f"{agreement}_{reported}"] += 1
    correct = counts["true_positive"]
    predicted = correct + counts["false_positive"]
    actual = correct + counts["false_negative"]
    return {
        **counts,
        "precision": round(correct / predicted, 4) if predicted else None,
        "recall": round(correct / actual, 4) if actual else None,
    }


def assess_response_sla(data):
    """Assess first-response deadlines at an explicit report timestamp."""
    as_of = _timestamp(data["as_of"])
    reviews = []
    for row in sorted(data["tickets"], key=lambda ticket: ticket["id"]):
        opened = _timestamp(row["opened_at"])
        target = _positive(data["targets_minutes"][row["priority"]], "target_minutes")
        deadline = opened + timedelta(minutes=target)
        response = _timestamp(row["responded_at"]) if row.get("responded_at") else None
        if opened > as_of or (response is not None and not opened <= response <= as_of):
            state = "invalid_timeline"
        elif response is not None:
            state = "responded_on_time" if response <= deadline else "responded_late"
        else:
            state = "breached" if as_of > deadline else "pending"
        reviews.append({"id": row["id"], "deadline": _utc_text(deadline), "state": state})
    return {"tickets": reviews}


def assess_restore_drills(data):
    """Check whether each dataset has a recent successful restore drill."""
    as_of = _timestamp(data["as_of"])
    horizon = timedelta(hours=_positive(data["max_age_hours"], "max_age_hours"))
    latest = {}
    successes = {}
    for row in data["drills"]:
        dataset = row["dataset"]
        time = _timestamp(row["time"])
        outcome = row["outcome"]
        if outcome not in {"success", "failure"}:
            raise ValueError(f"Unknown restore drill outcome for {dataset}")
        if time > as_of:
            continue
        if dataset not in latest or time > latest[dataset][0]:
            latest[dataset] = (time, outcome)
        elif time == latest[dataset][0] and outcome != latest[dataset][1]:
            latest[dataset] = (time, "conflicting_outcomes")
        if outcome == "success" and (dataset not in successes or time > successes[dataset]):
            successes[dataset] = time
    results = []
    for dataset in sorted(set(data["datasets"])):
        success = successes.get(dataset)
        if success is None:
            state = "no_success_recorded"
        elif as_of - success > horizon:
            state = "stale_success"
        else:
            state = "recent_success"
        results.append({
            "dataset": dataset, "state": state,
            "last_success": _utc_text(success) if success is not None else None,
            "latest_outcome": latest[dataset][1] if dataset in latest else None,
        })
    return {"datasets": results}


def reconcile_change_windows(data):
    """Match change events to supplied approvals by target, action and time."""
    windows = defaultdict(list)
    for row in data["approvals"]:
        start, end = _timestamp(row["start"]), _timestamp(row["end"])
        if end <= start:
            raise ValueError(f"Approval {row['id']} ends before or at its start")
        windows[(row["target"], row["action"])].append((start, end, row["id"]))
    changes = []
    for row in sorted(data["changes"], key=lambda change: change["id"]):
        time = _timestamp(row["time"])
        candidates = windows[(row["target"], row["action"])]
        matches = sorted({approval for start, end, approval in candidates if start <= time < end})
        if matches:
            state = "within_approved_window"
        elif candidates:
            state = "outside_approved_window"
        else:
            state = "no_approval_recorded"
        changes.append({"id": row["id"], "state": state, "approval_ids": matches})
    return {"changes": changes}


def find_logging_coverage_gaps(data):
    """Find expected log sources with no events in hourly reporting buckets."""
    start = _timestamp(data["start"])
    hours = _positive(data["hours"], "hours")
    end = start + timedelta(hours=hours)
    expected = set(data["sources"])
    seen = defaultdict(set)
    for row in data["events"]:
        source, time = row["source"], _timestamp(row["time"])
        if source in expected and start <= time < end:
            index = (time - start) // timedelta(hours=1)
            seen[source].add(index)
    coverage = []
    for source in sorted(expected):
        missing = [
            _utc_text(start + timedelta(hours=index)) for index in range(hours)
            if index not in seen[source]
        ]
        coverage.append({"source": source, "observed_hours": len(seen[source]), "missing_hours": missing})
    return {"start": _utc_text(start), "hours": hours, "sources": coverage}


def audit_incident_handoff(data):
    """Check an incident handoff for ownership, action and traceable evidence."""
    handoff = data["handoff"]
    evidence = set(data["available_evidence"])
    required_fields = ("owner", "summary", "next_action")
    missing = [
        field for field in required_fields
        if not isinstance(handoff.get(field), str) or not handoff[field].strip()
    ]
    timeline = handoff.get("timeline", [])
    if not timeline:
        missing.append("timeline")
    invalid = []
    unknown = set()
    times = []
    for index, row in enumerate(timeline, 1):
        reference = row.get("evidence_id")
        if isinstance(reference, str) and reference and reference not in evidence:
            unknown.add(reference)
        try:
            time = _timestamp(row["time"])
        except (KeyError, TypeError, ValueError):
            time = None
        detail = row.get("event")
        if time is None or not isinstance(reference, str) or not reference.strip() or not isinstance(detail, str) or not detail.strip():
            invalid.append(index)
        if time is not None:
            times.append(time)
    chronological = times == sorted(times)
    return {
        "case_id": handoff["case_id"],
        "ready": not (missing or invalid or unknown) and chronological,
        "missing_fields": missing,
        "unknown_evidence_ids": sorted(unknown),
        "invalid_timeline_entries": invalid,
        "chronological": chronological,
    }

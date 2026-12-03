"""Contract, release readiness and operational reporting examples."""

from collections import defaultdict
from fractions import Fraction

from ._input import ceiling, elapsed_seconds, identifier, index, integer, timestamp_label, utc_timestamp


def api_contract_review(data):
    """Report compatibility breaks between normalized request and response contracts."""
    current = index(data["current"], "operation")
    proposed = index(data["proposed"], "operation")
    breaking = []
    for operation in sorted(current):
        if operation not in proposed:
            breaking.append({"operation": operation, "field": None, "cause": "operation_removed"})
            continue
        old, new = current[operation], proposed[operation]
        for direction in ("request", "response"):
            before, after = old[direction], new[direction]
            for field in sorted(before.keys() | after.keys()):
                why = None
                if field not in after:
                    why = f"{direction}_field_removed"
                elif field not in before:
                    if direction == "request" and after[field]["required"]:
                        why = "required_request_field_added"
                elif before[field]["type"] != after[field]["type"]:
                    why = f"{direction}_type_changed"
                elif direction == "request" and not before[field]["required"] and after[field]["required"]:
                    why = "request_field_became_required"
                elif direction == "response" and before[field]["required"] and not after[field]["required"]:
                    why = "response_field_became_optional"
                if why:
                    breaking.append({"operation": operation, "field": field, "cause": why})
    return {"compatible": not breaking, "breaking": breaking, "added_operations": sorted(proposed.keys() - current.keys())}


def migration_order_gate(data):
    """Check execution order and expand, backfill and contract release prerequisites."""
    complete = {identifier(name, "applied migration") for name in data["applied_migrations"]}
    rollout = data["rollout_evidence"]
    plan = index(data["planned"], "migration")
    execute, already_applied, blockers = [], [], []
    for name, migration in plan.items():
        phase = migration["phase"]
        if phase not in {"expand", "backfill", "contract"}:
            raise ValueError(f"unknown migration phase for {name}")
        if name in complete:
            already_applied.append(name)
            continue
        missing = sorted(set(migration["depends_on"]) - complete)
        conditions = []
        if phase == "contract":
            for key in ("backfill_verified", "old_app_retired", "rollback_window_closed"):
                if rollout.get(key) is not True:
                    conditions.append(key)
        if missing or conditions:
            blockers.append({"migration": name, "missing_dependencies": missing, "missing_rollout_evidence": conditions})
        else:
            execute.append(name)
            complete.add(name)
    return {
        "decision": "BLOCK" if blockers else "PASS",
        "executable_in_order": execute,
        "already_applied": already_applied,
        "blockers": blockers,
    }


def cache_origin_headroom(data):
    """Model steady origin traffic and a full cold cache from per-route estimates."""
    budget = integer(data["origin_budget_rps"], "origin_budget_rps", minimum=1)
    routes = index(data["routes"], "route")
    steady = Fraction(0)
    cold = 0
    by_route = {}
    for name, route in sorted(routes.items()):
        traffic = integer(route["traffic_rps"], "traffic_rps")
        hit_rate = integer(route["hit_rate_bps"], "hit_rate_bps", maximum=10000)
        origin = Fraction(traffic * (10000 - hit_rate), 10000)
        by_route[name] = ceiling(origin)
        steady += origin
        cold += traffic
    return {
        "steady_origin_rps_ceil": ceiling(steady),
        "steady_headroom_rps_floor": budget - ceiling(steady),
        "cold_origin_rps": cold,
        "steady_over_budget": steady > budget,
        "cold_over_budget": cold > budget,
        "origin_rps_by_route_ceil": by_route,
    }


def synthetic_regional_quorum(data):
    """Require fresh successful evidence from a minimum number of required regions."""
    as_of = utc_timestamp(data["as_of"])
    freshness = integer(data["freshness_seconds"], "freshness_seconds", minimum=1)
    regions = sorted(set(data["regions"]))
    quorum = integer(data["min_healthy_regions"], "min_healthy_regions", minimum=1, maximum=len(regions))
    latest = {}
    seen = set()
    for probe in data["probes"]:
        region = probe["region"]
        if region not in regions:
            continue
        at = utc_timestamp(probe["at"])
        key = (region, at)
        if key in seen:
            raise ValueError(f"probe timestamps must be distinct for {region}")
        seen.add(key)
        if probe["result"] not in {"PASS", "FAIL"}:
            raise ValueError(f"invalid probe result for {region}")
        if region not in latest or at > latest[region][0]:
            latest[region] = (at, probe["result"])
    statuses = {}
    for region in regions:
        if region not in latest:
            statuses[region] = "MISSING"
            continue
        at, result = latest[region]
        age = elapsed_seconds(at, as_of)
        if age < 0:
            statuses[region] = "FUTURE"
        elif age > freshness:
            statuses[region] = "STALE"
        else:
            statuses[region] = result
    healthy = list(region for region, status in statuses.items() if status == "PASS")
    return {"decision": "PASS" if len(healthy) >= quorum else "BLOCK", "healthy_regions": healthy, "regions": statuses}


def _nearest_rank(values, percentile):
    if not values:
        return None
    rank = ceiling(Fraction(len(values) * percentile, 100))
    return sorted(values)[rank - 1]


def ci_queue_delay_report(data):
    """Summarize completed queue waits and outstanding age by runner label."""
    now = utc_timestamp(data["as_of"])
    threshold = integer(data["slow_queue_threshold_seconds"], "slow_queue_threshold_seconds")
    started, pending = defaultdict(list), defaultdict(list)
    for job in index(data["jobs"], "id").values():
        label = identifier(job["runner_label"], "runner_label")
        enqueued = utc_timestamp(job["queued_at"])
        if job.get("started_at") is None:
            duration = elapsed_seconds(enqueued, now)
            if duration < 0:
                raise ValueError("queued time cannot be after as_of")
            pending[label].append(duration)
        else:
            begin = utc_timestamp(job["started_at"])
            duration = elapsed_seconds(enqueued, begin)
            if duration < 0 or begin > now:
                raise ValueError("started time must be between queued time and as_of")
            started[label].append(duration)

    labels = []
    slow = []
    for label in sorted(started.keys() | pending.keys()):
        wait_p50 = _nearest_rank(started[label], 50)
        wait_p95 = _nearest_rank(started[label], 95)
        longest = max(pending[label], default=None)
        if any(value is not None and value > threshold for value in (wait_p95, longest)):
            slow.append(label)
        labels.append({
            "label": label,
            "started_jobs": len(started[label]),
            "pending_jobs": len(pending[label]),
            "p50_seconds": wait_p50,
            "p95_seconds": wait_p95,
            "oldest_pending_seconds": longest,
        })
    return {"labels": labels, "slow_labels": slow}


def release_note_coverage(data):
    """Join product commits to issue records and show missing release evidence."""
    records = index(data["issues"], "id")
    commits = index(data["commits"], "sha")
    grouped = defaultdict(list)
    unlinked = []
    internal = []
    for sha, commit in sorted(commits.items()):
        if commit["scope"] == "internal":
            internal.append(sha)
        elif commit["scope"] == "product":
            issue = commit.get("issue")
            if issue:
                grouped[identifier(issue, "issue")].append(sha)
            else:
                unlinked.append(sha)
        else:
            raise ValueError(f"invalid scope for {sha}")

    items = []
    for issue, shas in sorted(grouped.items()):
        evidence = records.get(issue)
        gaps = []
        if evidence is None:
            gaps.append("issue_record_missing")
        else:
            if not isinstance(evidence.get("release_note"), str) or not evidence["release_note"].strip():
                gaps.append("release_note_missing")
            if evidence.get("qa_result") != "PASS":
                gaps.append("qa_evidence_missing")
        items.append({"issue": issue, "commits": shas, "gaps": gaps})
    return {
        "decision": "BLOCK" if unlinked or any(item["gaps"] for item in items) else "PASS",
        "issues": items,
        "unlinked_product_commits": unlinked,
        "internal_commits": internal,
    }


def incident_timeline(data):
    """Reconstruct evidence timestamps and estimate impact and response durations."""
    phase_rank = {phase: rank for rank, phase in enumerate(("impact_started", "detected", "acknowledged", "recovered"))}
    now = utc_timestamp(data["as_of"])
    events = index(data["events"], "event")
    ordered = {}
    for phase, event in events.items():
        if phase not in phase_rank:
            raise ValueError(f"unknown incident phase {phase}")
        at = utc_timestamp(event["at"])
        if at > now:
            raise ValueError(f"{phase} cannot occur after as_of")
        ordered[phase] = at
    if "impact_started" not in ordered:
        raise ValueError("impact_started is required")
    start = ordered["impact_started"]
    recovery = ordered.get("recovered")
    detected = ordered.get("detected")
    acknowledged = ordered.get("acknowledged")
    if recovery is not None and recovery < start:
        raise ValueError("recovery precedes impact")
    if acknowledged is not None and (detected is None or acknowledged < detected):
        raise ValueError("acknowledgement requires preceding detection")
    return {
        "status": "RECOVERED" if recovery else "ONGOING",
        "impact_seconds": elapsed_seconds(start, recovery or now),
        "detection_offset_seconds": elapsed_seconds(start, detected) if detected is not None else None,
        "acknowledgement_seconds": elapsed_seconds(detected, acknowledged) if acknowledged is not None else None,
        "timeline": [
            {"event": event, "at": timestamp_label(at)}
            for event, at in sorted(ordered.items(), key=lambda item: (item[1], phase_rank[item[0]]))
        ],
    }

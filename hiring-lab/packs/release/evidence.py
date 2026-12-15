"""Pipeline evidence, test signals and canary promotion decisions."""

from datetime import timedelta
from fractions import Fraction
from heapq import heappop, heappush
import re

from ._input import calendar_day, ceiling, identifier, index, integer, utc_timestamp


_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")


def digest(value):
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValueError("image digest must be a lowercase sha256 digest")
    return value


def release_gate(data):
    """Fail closed on missing, inconsistent, incomplete or adverse release evidence."""
    candidate = digest(data["candidate_digest"])
    policy = data["policy"]
    minimum_tests = integer(policy["min_tests"], "min_tests", minimum=1)
    target_namespace = identifier(policy["namespace"], "namespace")
    minimum_requests = integer(policy["min_canary_requests"], "min_canary_requests", minimum=1)
    error_limit = integer(policy["max_canary_error_bps"], "max_canary_error_bps", maximum=10000)
    latency_limit = integer(policy["max_canary_p95_ms"], "max_canary_p95_ms", minimum=1)

    build = data.get("jenkins")
    tests = data.get("junit")
    rollout = data.get("rollout")
    canary = data.get("canary")
    blockers = []

    if build is None:
        blockers.append("jenkins_missing")
    else:
        build_id = identifier(build["build_id"], "build_id")
        if build["result"] != "SUCCESS":
            blockers.append("jenkins_result_not_success")
        if digest(build["artifact_digest"]) != candidate:
            blockers.append("jenkins_digest_mismatch")

    if tests is None:
        blockers.append("junit_missing")
    else:
        if build is None or identifier(tests["build_id"], "junit build_id") != build_id:
            blockers.append("junit_build_unverified")
        if digest(tests["artifact_digest"]) != candidate:
            blockers.append("junit_digest_mismatch")
        totals = {name: integer(tests[name], name) for name in ("tests", "failures", "errors", "skipped")}
        if sum(totals[name] for name in ("failures", "errors", "skipped")) > totals["tests"]:
            raise ValueError("JUnit failures, errors and skipped exceed total tests")
        if totals["tests"] - totals["skipped"] < minimum_tests:
            blockers.append("junit_insufficient_executed_tests")
        if totals["failures"] or totals["errors"]:
            blockers.append("junit_test_failures")

    if rollout is None:
        blockers.append("rollout_missing")
    else:
        if identifier(rollout["namespace"], "rollout namespace") != target_namespace:
            blockers.append("rollout_namespace_mismatch")
        if digest(rollout["artifact_digest"]) != candidate:
            blockers.append("rollout_digest_mismatch")
        generation = integer(rollout["generation"], "generation", minimum=1)
        observed = integer(rollout["observed_generation"], "observed_generation")
        desired = integer(rollout["desired_replicas"], "desired_replicas", minimum=1)
        updated = integer(rollout["updated_replicas"], "updated_replicas")
        available = integer(rollout["available_replicas"], "available_replicas")
        if observed != generation:
            blockers.append("rollout_generation_unobserved")
        if updated != desired or available < desired or rollout["condition"] != "AVAILABLE":
            blockers.append("rollout_incomplete")

    if canary is None:
        blockers.append("canary_missing")
    else:
        if digest(canary["artifact_digest"]) != candidate:
            blockers.append("canary_digest_mismatch")
        requests = integer(canary["requests"], "canary requests")
        errors = integer(canary["errors"], "canary errors", maximum=requests)
        p95 = integer(canary["p95_ms"], "canary p95_ms")
        if requests < minimum_requests:
            blockers.append("canary_insufficient_requests")
        if errors * 10000 > error_limit * requests:
            blockers.append("canary_error_rate_exceeded")
        if p95 > latency_limit:
            blockers.append("canary_latency_exceeded")

    return {"decision": "BLOCK" if blockers else "PASS", "candidate_digest": candidate, "blockers": blockers}


def jenkins_critical_path(data):
    """Compute a dependency graph's critical path from measured stage durations."""
    stages = index(data["stages"], "stage")
    durations = {name: integer(stage["seconds"], "seconds") for name, stage in stages.items()}
    incoming = {}
    outgoing = {name: [] for name in stages}
    for name, stage in stages.items():
        parents = set(stage["depends_on"])
        if not parents <= stages.keys():
            raise ValueError(f"unknown dependencies for {name}")
        incoming[name] = len(parents)
        for parent in parents:
            outgoing[parent].append(name)

    ready = []
    best = {}
    for name, degree in incoming.items():
        if degree == 0:
            best[name] = (durations[name], (name,))
            heappush(ready, name)

    visited = 0
    while ready:
        name = heappop(ready)
        visited += 1
        length, path = best[name]
        for child in outgoing[name]:
            candidate = (length + durations[child], path + (child,))
            incumbent = best.get(child)
            if incumbent is None or (
                candidate[0] > incumbent[0] or (candidate[0] == incumbent[0] and candidate[1] < incumbent[1])
            ):
                best[child] = candidate
            incoming[child] -= 1
            if incoming[child] == 0:
                heappush(ready, child)

    if visited != len(stages):
        raise ValueError("stage dependency graph contains a cycle")
    complete_paths = (best[name] for name, children in outgoing.items() if not children)
    length, path = min(complete_paths, key=lambda result: (-result[0], result[1]), default=(0, ()))
    return {"critical_path": list(path), "critical_seconds": length, "serial_seconds": sum(durations.values())}


def junit_retry_classification(data):
    """Classify final test outcomes while retaining evidence of failed attempts."""
    cases = index(data["cases"], "case")
    groups = {name: [] for name in ("passed", "recovered", "failed", "skipped", "inconclusive")}
    valid = {"pass", "fail", "error", "skip"}
    for name, record in sorted(cases.items()):
        attempts = record["attempts"]
        if not attempts or any(attempt not in valid for attempt in attempts):
            raise ValueError(f"invalid attempts for {name}")
        adverse_seen = any(attempt in {"fail", "error"} for attempt in attempts[:-1])
        final = attempts[-1]
        if final == "pass":
            group = "recovered" if adverse_seen else "passed"
        elif final == "skip":
            group = "inconclusive" if adverse_seen else "skipped"
        else:
            group = "failed"
        groups[group].append(name)
    return {**groups, "retry_attempts": sum(len(case["attempts"]) - 1 for case in cases.values())}


def quarantine_expiry(data):
    """Find expired, upcoming and unowned entries on an explicit calendar date."""
    audit_day = calendar_day(data["as_of"])
    notice = timedelta(days=integer(data["notice_days"], "notice_days", maximum=366))
    entries = index(data["entries"], "case")
    expired = []
    due_soon = []
    unowned = []
    for case, record in sorted(entries.items()):
        expires = calendar_day(record["expires_on"])
        if expires < audit_day:
            expired.append(case)
        elif expires <= audit_day + notice:
            due_soon.append(case)
        if not isinstance(record.get("owner"), str) or not record["owner"].strip():
            unowned.append(case)
    return {"expired": expired, "due_soon": due_soon, "unowned": unowned, "requires_review": bool(expired or unowned)}


def balance_test_shards(data):
    """Use longest processing time first with an explicit duration estimate fallback."""
    count = integer(data["shards"], "shards", minimum=1)
    fallback = integer(data["fallback_ms"], "fallback_ms", minimum=1)
    tests = index(data["tests"], "test")
    assigned = [[] for _ in range(count)]
    estimates = {}
    missing_estimate = []
    for test, record in sorted(tests.items()):
        if record.get("duration_ms") is None:
            missing_estimate.append(test)
            estimates[test] = fallback
        else:
            estimates[test] = integer(record["duration_ms"], "duration_ms", minimum=1)
    loads = [(0, slot) for slot in range(count)]
    for test, duration in sorted(estimates.items(), key=lambda item: (-item[1], item[0])):
        load, slot = heappop(loads)
        assigned[slot].append(test)
        heappush(loads, (load + duration, slot))
    return {
        "shards": [{"id": slot + 1, "estimated_ms": load, "tests": assigned[slot]} for load, slot in sorted(loads, key=lambda item: item[1])],
        "makespan_ms": max(load for load, _ in loads),
        "fallback_tests": missing_estimate,
    }


def artifact_promotion_ledger(data):
    """Check that the same candidate moved through every required environment in order."""
    expected = digest(data["candidate_digest"])
    sequence = data["required_order"]
    if not sequence or len(sequence) != len(set(sequence)):
        raise ValueError("required_order must contain distinct stages")
    records = index(data["records"], "stage")
    missing, mismatches, out_of_order = [], [], []
    previous_time = None
    for stage in sequence:
        if stage not in records:
            missing.append(stage)
            continue
        record = records[stage]
        if digest(record["artifact_digest"]) != expected:
            mismatches.append(stage)
        when = utc_timestamp(record["completed_at"])
        if previous_time is not None and when < previous_time:
            out_of_order.append(stage)
        previous_time = when if previous_time is None else max(previous_time, when)
    return {
        "decision": "BLOCK" if missing or mismatches or out_of_order else "PASS",
        "missing_stages": missing,
        "digest_mismatches": mismatches,
        "out_of_order": out_of_order,
        "unexpected_stages": sorted(records.keys() - set(sequence)),
    }


def change_window_guard(data):
    """Compare a proposed half open interval against approved and blocked intervals."""
    proposed_start = utc_timestamp(data["start"])
    proposed_end = utc_timestamp(data["end"])
    if proposed_start >= proposed_end:
        raise ValueError("proposed end must be after start")
    covering = []
    conflicts = []
    for name, window in sorted(index(data["windows"], "name").items()):
        start = utc_timestamp(window["start"])
        end = utc_timestamp(window["end"])
        if start >= end:
            raise ValueError(f"{name} must end after it starts")
        if window["type"] == "approved":
            if start <= proposed_start and proposed_end <= end:
                covering.append(name)
        elif window["type"] == "blackout":
            if max(start, proposed_start) < min(end, proposed_end):
                conflicts.append(name)
        else:
            raise ValueError(f"unknown window type for {name}")
    return {"decision": "ALLOW" if covering and not conflicts else "BLOCK", "covering_windows": covering, "blackout_conflicts": conflicts}


def canary_budget_comparison(data):
    """Compare baseline and candidate error rates using integer counts."""
    minimum = integer(data["min_requests_each"], "min_requests_each", minimum=1)
    max_increase = integer(data["max_increase_bps"], "max_increase_bps", maximum=10000)
    max_absolute = integer(data["max_canary_bps"], "max_canary_bps", maximum=10000)
    requests = {}
    exact = {}
    for scope in ("baseline", "canary"):
        requests[scope] = integer(data[scope]["requests"], f"{scope} requests")
        errors = integer(data[scope]["errors"], f"{scope} errors", maximum=requests[scope])
        exact[scope] = Fraction(errors * 10000, requests[scope]) if requests[scope] else None
    low_volume = [scope for scope, count in requests.items() if count < minimum]
    difference = exact["canary"] - exact["baseline"] if all(rate is not None for rate in exact.values()) else None
    breaches = []
    if not low_volume:
        if exact["canary"] > max_absolute:
            breaches.append("absolute_error_rate")
        if difference > max_increase:
            breaches.append("baseline_regression")
    return {
        "decision": "HOLD" if low_volume else "BLOCK" if breaches else "PASS",
        "low_volume": low_volume,
        "breaches": breaches,
        "rates_bps_ceil": {scope: ceiling(rate) if rate is not None else None for scope, rate in exact.items()},
        "increase_bps_ceil": ceiling(difference) if difference is not None else None,
    }


def blue_green_plan(data):
    """Rehearse a traffic plan from zero to full candidate share."""
    limit = integer(data["max_step_pct"], "max_step_pct", minimum=1, maximum=100)
    ready = data["ready_backends"]
    stages = data["stages"]
    if not stages:
        raise ValueError("at least one traffic stage is required")
    violations = []
    previous = 0
    names = index(stages, "name")
    for name, stage in names.items():
        stable = integer(stage["stable_pct"], "stable_pct", maximum=100)
        candidate = integer(stage["candidate_pct"], "candidate_pct", maximum=100)
        for condition, reason in (
            (stable + candidate != 100, "weights_must_sum_to_100"),
            (candidate < previous, "candidate_share_decreases"),
            (candidate - previous > limit, "candidate_step_too_large"),
            (stable > 0 and "stable" not in ready, "stable_backend_not_ready"),
            (candidate > 0 and "candidate" not in ready, "candidate_backend_not_ready"),
        ):
            if condition:
                violations.append({"stage": name, "reason": reason})
        previous = candidate
    if previous != 100:
        violations.append({"stage": stages[-1]["name"], "reason": "candidate_share_must_finish_at_100"})
    return {"decision": "BLOCK" if violations else "PASS", "violations": violations, "final_candidate_pct": previous}

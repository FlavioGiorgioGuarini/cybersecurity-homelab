"""Deployment, cluster snapshot and preproduction scheduling checks."""

from collections import Counter
from datetime import timedelta
import json

from ._input import elapsed_seconds, identifier, index, integer, timestamp_label, utc_timestamp


def rollback_signal_replay(data):
    """Trigger on consecutive unhealthy, recent samples with adequate observations."""
    consecutive = integer(data["consecutive_breaches"], "consecutive_breaches", minimum=1)
    min_requests = integer(data["min_requests"], "min_requests", minimum=1)
    max_gap = integer(data["max_gap_seconds"], "max_gap_seconds", minimum=1)
    max_error = integer(data["max_error_bps"], "max_error_bps", maximum=10000)
    max_latency = integer(data["max_p95_ms"], "max_p95_ms", minimum=1)
    samples = sorted(((utc_timestamp(sample["at"]), sample) for sample in data["samples"]), key=lambda item: item[0])
    previous = None
    streak = 0
    trigger = None
    evaluated = 0
    for at, sample in samples:
        if previous == at:
            raise ValueError("sample timestamps must be distinct")
        if previous is not None and elapsed_seconds(previous, at) > max_gap:
            streak = 0
        previous = at
        count = integer(sample["requests"], "requests")
        errors = integer(sample["errors"], "errors", maximum=count)
        latency = integer(sample["p95_ms"], "p95_ms")
        if count < min_requests:
            streak = 0
            continue
        evaluated += 1
        if errors * 10000 > max_error * count or latency > max_latency:
            streak += 1
            if streak == consecutive and trigger is None:
                trigger = timestamp_label(at)
        else:
            streak = 0
    return {
        "decision": "ROLLBACK" if trigger else "MONITOR" if evaluated else "INSUFFICIENT_DATA",
        "triggered_at": trigger,
        "evaluated_samples": evaluated,
        "current_breach_streak": streak,
    }


def openshift_rollout_triage(data):
    """Summarize an imported rollout snapshot using candidate pod reasons."""
    rollout = data["deployment"]
    desired = integer(rollout["desired_replicas"], "desired_replicas", minimum=1)
    total = integer(rollout["replicas"], "replicas")
    updated = integer(rollout["updated_replicas"], "updated_replicas")
    available = integer(rollout["available_replicas"], "available_replicas")
    observed = integer(rollout["observed_generation"], "observed_generation")
    generation = integer(rollout["generation"], "generation", minimum=1)
    pods = index(data["candidate_pods"], "pod")
    actionable = {"CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff", "ReadinessProbeFailed", "Unschedulable"}
    counts = Counter(pod["reason"] for pod in pods.values() if pod.get("reason") in actionable)
    if observed != generation:
        result = "AWAITING_CONTROLLER"
    elif rollout["progress_deadline_exceeded"]:
        result = "DEADLINE_EXCEEDED"
    elif updated == desired == available == total and not counts:
        result = "HEALTHY"
    elif counts:
        result = "INVESTIGATE_PODS"
    else:
        result = "PROGRESSING"
    return {
        "status": result,
        "missing_updated_replicas": max(0, desired - updated),
        "missing_available_replicas": max(0, desired - available),
        "pod_reason_counts": dict(sorted(counts.items())),
    }


def surge_capacity_audit(data):
    """Estimate how many identical surge replicas fit on eligible nodes."""
    pod = data["pod_request"]
    pod_cpu = integer(pod["cpu_m"], "pod cpu_m", minimum=1)
    pod_memory = integer(pod["memory_mib"], "pod memory_mib", minimum=1)
    surge = integer(data["required_surge_replicas"], "required_surge_replicas")
    capacity = {}
    ineligible = []
    for name, node in sorted(index(data["nodes"], "node").items()):
        if not node["eligible"]:
            ineligible.append(name)
            continue
        cpu = integer(node["free_cpu_m"], "free_cpu_m")
        memory = integer(node["free_memory_mib"], "free_memory_mib")
        capacity[name] = min(cpu // pod_cpu, memory // pod_memory)
    slots = sum(capacity.values())
    return {
        "decision": "PASS" if slots >= surge else "BLOCK",
        "replica_slots": slots,
        "shortfall": max(0, surge - slots),
        "slots_by_node": capacity,
        "ineligible_nodes": ineligible,
    }


def drain_disruption_plan(data):
    """Check a simultaneous node drain against imported disruption headroom."""
    nodes = set(data["drain_nodes"])
    budgets = index(data["budgets"], "workload")
    pods = index(data["pods"], "pod")
    drain_counts = Counter(pod["workload"] for pod in pods.values() if pod["node"] in nodes and pod["ready"])
    unavailable = sorted(name for name, pod in pods.items() if pod["node"] in nodes and not pod["ready"])
    blockers = []
    for service, requested in sorted(drain_counts.items()):
        budget = budgets.get(service)
        allowed = integer(budget["disruptions_allowed"], "disruptions_allowed") if budget is not None else None
        if allowed is None or requested > allowed:
            blockers.append({"workload": service, "additional_disruptions": requested, "allowed": allowed})
    return {
        "decision": "BLOCK" if blockers else "PASS",
        "disruptions_by_workload": dict(sorted(drain_counts.items())),
        "unready_pods_on_drain_nodes": unavailable,
        "blockers": blockers,
    }


def _config_leaves(value, path=""):
    if not isinstance(value, dict) or not value:
        return {path: value}
    result = {}
    for key, child in value.items():
        escaped_key = key.replace("~", "~0").replace("/", "~1")
        result.update(_config_leaves(child, f"{path}/{escaped_key}"))
    return result


def config_parity_audit(data):
    """Compare normalized configuration values without returning their contents."""
    reference = _config_leaves(data["reference"])
    candidate = _config_leaves(data["candidate"])
    allowed = set(data["allowed_difference_paths"])
    differences = []
    waived = []
    for path in sorted(reference.keys() | candidate.keys()):
        if path not in reference:
            kind = "added"
        elif path not in candidate:
            kind = "removed"
        elif json.dumps(reference[path], sort_keys=True) != json.dumps(candidate[path], sort_keys=True):
            kind = "changed"
        else:
            continue
        record = {"path": path, "kind": kind}
        (waived if path in allowed else differences).append(record)
    return {"decision": "BLOCK" if differences else "PASS", "differences": differences, "approved_differences": waived}


def _namespace_index(records, key):
    result = {}
    for record in records:
        identity = (identifier(record["namespace"], "namespace"), identifier(record[key], key))
        if identity in result:
            raise ValueError(f"duplicate {key} {identity[0]}/{identity[1]}")
        result[identity] = record
    return result


def service_selector_audit(data):
    """Resolve eligible ready pod targets for every configured Service port."""
    services = _namespace_index(data["services"], "service")
    pods = _namespace_index(data["pods"], "pod")
    report = []
    uncovered = []
    for (namespace, name), service in sorted(services.items()):
        selector = service["selector"]
        if not selector:
            raise ValueError(f"{name} must have a nonempty selector")
        if not service["ports"]:
            raise ValueError(f"{name} must declare a port")
        selected = [
            pod for (pod_namespace, _), pod in sorted(pods.items())
            if pod_namespace == namespace and all(pod["labels"].get(key) == value for key, value in selector.items())
        ]
        for port_name, port in sorted(index(service["ports"], "name").items()):
            target = port["target_port"]
            protocol = port.get("protocol", "TCP")
            if type(target) is int:
                integer(target, "target_port", minimum=1, maximum=65535)
                endpoints = [pod["pod"] for pod in selected if pod["ready"] and pod.get("ip")]
            else:
                identifier(target, "target_port")
                endpoints = [
                    pod["pod"] for pod in selected if pod["ready"] and pod.get("ip") and any(
                        declaration["name"] == target and declaration.get("protocol", "TCP") == protocol
                        for declaration in pod["ports"]
                    )
                ]
            report.append({
                "namespace": namespace,
                "service": name,
                "port": port_name,
                "selected_pods": len(selected),
                "ready_endpoints": endpoints,
            })
            if not endpoints:
                uncovered.append(f"{namespace}/{name}/{port_name}")
    return {"decision": "BLOCK" if uncovered else "PASS", "ports_without_endpoints": uncovered, "ports": report}


def deployment_resource_policy(data):
    """Audit explicit requests and limits against a deployment allocation budget."""
    replicas = integer(data["replicas"], "replicas", minimum=1)
    dimensions = ("cpu_m", "memory_mib")
    total = {dimension: 0 for dimension in dimensions}
    violations = []
    for name, container in sorted(index(data["containers"], "container").items()):
        for dimension in dimensions:
            request = container.get("request", {}).get(dimension)
            limit = container.get("limit", {}).get(dimension)
            if request is None:
                violations.append({"container": name, "resource": dimension, "cause": "request_missing"})
            else:
                request = integer(request, "request", minimum=1)
                total[dimension] += replicas * request
            if limit is None:
                violations.append({"container": name, "resource": dimension, "cause": "limit_missing"})
            elif integer(limit, "limit", minimum=1) < (request or 0):
                violations.append({"container": name, "resource": dimension, "cause": "limit_below_request"})
    over_budget = [
        dimension for dimension in dimensions
        if total[dimension] > integer(data["allocation_budget"][dimension], "allocation budget")
    ]
    return {
        "decision": "BLOCK" if violations or over_budget else "PASS",
        "total_declared_request": total,
        "over_budget": over_budget,
        "violations": violations,
    }


def feature_flag_promotion(data):
    """Audit proposed traffic increases against named ownership and approval evidence."""
    limit = integer(data["max_step_pct"], "max_step_pct", minimum=1, maximum=100)
    flags = index(data["flags"], "flag")
    report = []
    for name, flag in sorted(flags.items()):
        current = integer(flag["current_pct"], "current_pct", maximum=100)
        target = integer(flag["target_pct"], "target_pct", maximum=100)
        reasons = []
        if target > current:
            if not flag.get("owner", "").strip():
                reasons.append("owner_missing")
            if flag["qa_verified"] is not True:
                reasons.append("qa_evidence_missing")
            if target - current > limit:
                reasons.append("step_limit_exceeded")
            target_regions = set(flag["target_regions"])
            if not target_regions:
                reasons.append("target_regions_missing")
            if target_regions - set(flag["approved_regions"]):
                reasons.append("regions_unapproved")
        report.append({"flag": name, "change_pct_points": target - current, "blockers": reasons})
    return {"decision": "BLOCK" if any(item["blockers"] for item in report) else "PASS", "flags": report}


def environment_lease_planner(data):
    """Place priority ordered requests into available gaps on one shared environment."""
    occupied = []
    for reservation in index(data["existing"], "id").values():
        start, end = utc_timestamp(reservation["start"]), utc_timestamp(reservation["end"])
        if start >= end:
            raise ValueError("existing lease must end after it starts")
        occupied.append((start, end))
    occupied.sort()
    if any(left[1] > right[0] for left, right in zip(occupied, occupied[1:])):
        raise ValueError("existing leases overlap")
    queue = []
    for name, request in index(data["requests"], "id").items():
        priority = integer(request["priority"], "priority")
        starts = utc_timestamp(request["earliest_start"])
        deadline = utc_timestamp(request["latest_end"])
        length = timedelta(minutes=integer(request["duration_minutes"], "duration_minutes", minimum=1))
        if starts >= deadline:
            raise ValueError(f"{name} must have a deadline after its earliest start")
        queue.append((-priority, deadline, name, starts, length))

    scheduled = []
    rejected = []
    for _, deadline, name, starts, length in sorted(queue):
        cursor = starts
        for start, end in occupied:
            if cursor + length <= start:
                break
            if cursor < end:
                cursor = end
        end = cursor + length
        if end > deadline:
            rejected.append(name)
            continue
        occupied.append((cursor, end))
        occupied.sort()
        scheduled.append({"id": name, "start": timestamp_label(cursor), "end": timestamp_label(end)})
    return {"scheduled": scheduled, "rejected": rejected}

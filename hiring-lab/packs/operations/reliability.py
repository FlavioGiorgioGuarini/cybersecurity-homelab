from collections import defaultdict, deque
from datetime import timedelta

from ._time import interval, timestamp_text, utc_timestamp


def slo_budget_replay(data):
    start, end = interval(data["from"], data["until"])
    target = data["target_bps"]
    if type(target) is not int or not 0 <= target <= 10_000:
        raise ValueError("target_bps must be an integer between 0 and 10000")
    requests = errors = bucket_count = zero_buckets = 0
    for bucket in data["buckets"]:
        if start <= utc_timestamp(bucket["at"]) < end:
            bucket_requests, bucket_errors = bucket["requests"], bucket["errors"]
            if type(bucket_requests) is not int or type(bucket_errors) is not int:
                raise ValueError("Bucket requests and errors must be integers")
            if not 0 <= bucket_errors <= bucket_requests:
                raise ValueError("Bucket errors must be between zero and requests")
            requests += bucket_requests
            errors += bucket_errors
            bucket_count += 1
            zero_buckets += bucket_requests == 0
    allowed_errors = requests * (10_000 - target) // 10_000
    availability = (
        ((requests - errors) * 20_000 + requests) // (2 * requests) if requests else None
    )
    return {
        "from": timestamp_text(start),
        "until": timestamp_text(end),
        "target_bps": target,
        "buckets_in_window": bucket_count,
        "zero_traffic_buckets": zero_buckets,
        "requests": requests,
        "errors": errors,
        "available_bps": availability,
        "allowed_errors": allowed_errors,
        "remaining_errors": allowed_errors - errors,
        "meets_target": errors <= allowed_errors if requests else None,
    }


def calculate_fleet_headroom(data):
    fleets = []
    for fleet in sorted(data["fleets"], key=lambda item: item["name"]):
        capacity = sum(fleet["active_node_units"])
        largest_node = max(fleet["active_node_units"], default=0)
        after_loss = capacity - largest_node
        demand = fleet["reserved_units"]
        fleets.append({
            "name": fleet["name"],
            "capacity_units": capacity,
            "after_largest_node_loss_units": after_loss,
            "headroom_units": after_loss - demand,
            "can_lose_one_node": bool(fleet["active_node_units"]) and after_loss >= demand,
        })
    return {"fleets": fleets}


def map_dependency_impact(data):
    downstream = defaultdict(set)
    for link in data["dependencies"]:
        downstream[link["depends_on"]].add(link["service"])
    root = data["failed_service"]
    distance = {root: 0}
    queue = deque([root])
    while queue:
        service = queue.popleft()
        for dependent in sorted(downstream[service]):
            if dependent not in distance:
                distance[dependent] = distance[service] + 1
                queue.append(dependent)
    return {
        "failed_service": root,
        "downstream": [
            {"service": service, "distance": hops}
            for service, hops in sorted(distance.items(), key=lambda item: (item[1], item[0]))
            if service != root
        ],
    }


def roll_up_request_latency(data):
    requests_by_route = defaultdict(list)
    for request in data["requests"]:
        requests_by_route[request["route"]].append(request)
    routes = []
    for route, requests in sorted(requests_by_route.items()):
        durations = sorted(request["duration_ms"] for request in requests)
        count = len(durations)
        routes.append({
            "route": route,
            "requests": count,
            "p50_ms": durations[(count * 50 + 99) // 100 - 1],
            "p95_ms": durations[(count * 95 + 99) // 100 - 1],
            "over_threshold": sum(duration > data["slow_ms"] for duration in durations),
            "http_5xx": sum(500 <= request["status"] <= 599 for request in requests),
        })
    return {"routes": routes}


def find_heartbeat_gaps(data):
    start, end = interval(data["from"], data["until"])
    window_seconds = int((end - start).total_seconds())
    cadence = data["interval_seconds"]
    if cadence <= 0 or window_seconds % cadence:
        raise ValueError("The heartbeat window must be a whole number of intervals")
    steps = window_seconds // cadence
    observed = set()
    off_schedule = 0
    for observation in data["observed"]:
        timestamp = utc_timestamp(observation)
        if start <= timestamp < end:
            delta = int((timestamp - start).total_seconds())
            if delta % cadence:
                off_schedule += 1
            else:
                observed.add(delta // cadence)
    previous = -1
    gaps = []
    for index in sorted(observed) + [steps]:
        if index > previous + 1:
            gaps.append({
                "from": timestamp_text(start + timedelta(seconds=(previous + 1) * cadence)),
                "until": timestamp_text(start + timedelta(seconds=index * cadence)),
                "missed": index - previous - 1,
            })
        previous = index
    return {
        "expected": steps,
        "observed": len(observed),
        "off_schedule": off_schedule,
        "gaps": gaps,
    }

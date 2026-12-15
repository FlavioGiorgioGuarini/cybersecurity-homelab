from collections import defaultdict
from datetime import date, timedelta
from fractions import Fraction

from ._time import interval, timestamp_text


def calculate_dock_power_budget(data):
    """Compare simultaneous peripheral demands with a dock's power budget.

    All values are integral milliwatts. The lower of charger and dock input
    ratings caps the supply, and reservations are deducted before peripheral
    loads. A negative margin includes any shortage in the reservations.
    """
    charger = data["charger_mw"]
    dock_limit = data["dock_input_limit_mw"]
    dock_reserve = data["dock_reserve_mw"]
    laptop_reserve = data["laptop_reserve_mw"]
    loads = data["peripherals_mw"]
    ratings = (charger, dock_limit, dock_reserve, laptop_reserve, *loads.values())

    if any(type(milliwatts) is not int or milliwatts < 0 for milliwatts in ratings):
        raise ValueError("Power ratings must be nonnegative integer milliwatts")

    usable_input = min(charger, dock_limit)
    reserved = dock_reserve + laptop_reserve
    draw = sum(loads.values())
    margin = usable_input - reserved - draw

    return {
        "usable_input_mw": usable_input,
        "reserved_mw": reserved,
        "peripheral_budget_mw": max(0, usable_input - reserved),
        "peripheral_draw_mw": draw,
        "remaining_mw": margin,
        "decision": "PASS" if margin >= 0 else "OVER_LIMIT",
    }


def find_worker_pool_overlaps(data):
    starts, ends = defaultdict(set), defaultdict(set)
    unique_ids = set()
    for job in data["jobs"]:
        job_id = job["id"]
        if job_id in unique_ids:
            raise ValueError(f"Duplicate execution ID {job_id}")
        unique_ids.add(job_id)
        started, ended = interval(job["started_at"], job["ended_at"])
        starts[started].add(job_id)
        ends[ended].add(job_id)

    active = set()
    previous = None
    peak = 0
    collisions = []
    for at in sorted(starts.keys() | ends.keys()):
        if len(active) > data["slots"]:
            collisions.append({
                "from": timestamp_text(previous),
                "until": timestamp_text(at),
                "running": sorted(active),
                "extra_slots_needed": len(active) - data["slots"],
            })
        active.difference_update(ends[at])
        active.update(starts[at])
        peak = max(peak, len(active))
        previous = at
    return {"peak_concurrency": peak, "over_capacity": collisions}


def forecast_consumer_drain(data):
    consumers = []
    for row in sorted(data["consumers"], key=lambda item: item["name"]):
        above_target = row["backlog_records"] - data["target_records"]
        drain = row["processed_per_minute"] - row["arriving_per_minute"]
        if above_target <= 0:
            status, minutes = "at_target", 0
        elif drain > 0:
            status, minutes = "draining", (above_target + drain - 1) // drain
        else:
            status, minutes = ("stalled" if drain == 0 else "growing"), None
        consumers.append({
            "name": row["name"],
            "net_drain_per_minute": drain,
            "minutes_to_target": minutes,
            "status": status,
        })
    return {"consumers": consumers}


def allocate_storage_invoice(data):
    usage = data["usage_bytes"]
    total_usage = sum(usage.values())
    invoice = data["invoice_cents"]
    if any(value < 0 for value in usage.values()):
        raise ValueError("Usage must be nonnegative")
    if total_usage == 0:
        return {"allocated_cents": dict.fromkeys(sorted(usage), 0), "unallocated_cents": invoice}

    return {"allocated_cents": _allocate_integer_share(invoice, usage), "unallocated_cents": 0}


def _allocate_integer_share(total, weights):
    weight_sum = sum(weights.values())
    allocations, remainders = {}, {}
    for name in sorted(weights):
        allocations[name], remainders[name] = divmod(total * weights[name], weight_sum)
    remaining = total - sum(allocations.values())
    ranked = sorted(allocations, key=lambda name: (-remainders[name], name))
    for name in ranked[:remaining]:
        allocations[name] += 1
    return allocations


def compare_cloud_invoices(data):
    previous, current = data["previous_cents"], data["current_cents"]
    services = []
    for service in sorted(previous.keys() | current.keys()):
        before, after = previous.get(service, 0), current.get(service, 0)
        if service not in previous:
            status = "new"
        elif service not in current:
            status = "removed"
        elif after > before:
            status = "increase"
        elif after < before:
            status = "decrease"
        else:
            status = "unchanged"
        services.append({
            "service": service,
            "previous_cents": before,
            "current_cents": after,
            "delta_cents": after - before,
            "status": status,
            "flagged": abs(after - before) > data["threshold_cents"],
        })
    return {"services": services, "total_delta_cents": sum(current.values()) - sum(previous.values())}


def plan_hardware_reorders(data):
    as_of = date.fromisoformat(data["as_of"])
    items = []
    for part in sorted(data["parts"], key=lambda item: item["sku"]):
        lead_days = part["lead_days"]
        if part["pack_size"] <= 0 or lead_days < 0:
            raise ValueError("Pack size must be positive and lead time nonnegative")
        delivery_date = as_of + timedelta(days=lead_days)
        inbound = sum(
            order["units"] for order in part["inbound"]
            if as_of <= date.fromisoformat(order["eta"]) <= delivery_date
        )
        projected = part["on_hand"] - part["reserved"] + inbound - part["daily_demand"] * lead_days
        needed = max(0, part["safety_stock"] - projected)
        pack = part["pack_size"]
        ordered = ((needed + pack - 1) // pack) * pack
        items.append({
            "sku": part["sku"],
            "inbound_in_time": inbound,
            "projected_units": projected,
            "reorder_units": ordered,
        })
    return {"items": items}


def calculate_onboarding_kits(data):
    recipe = data["recipe"]
    if not recipe or any(units <= 0 for units in recipe.values()):
        raise ValueError("A kit needs at least one part with a positive quantity")
    locations = []
    for location, stock in sorted(data["stock_by_location"].items()):
        component_limits = {
            part: stock.get(part, 0) // units for part, units in recipe.items()
        }
        ready = min(component_limits.values())
        locations.append({
            "location": location,
            "ready_kits": ready,
            "bottlenecks": sorted(part for part, limit in component_limits.items() if limit == ready),
        })
    ready_total = sum(location["ready_kits"] for location in locations)
    return {
        "locations": locations,
        "ready_kits": ready_total,
        "kit_shortfall": max(0, data["requested_kits"] - ready_total),
    }


def find_support_coverage_gaps(data):
    start, end = interval(data["from"], data["until"])
    shifts = [interval(shift["from"], shift["until"]) for shift in data["shifts"]]
    cursor = start
    gaps = []
    for shift_start, shift_end in sorted(shifts) + [(end, end)]:
        if shift_end <= start or shift_start > end:
            continue
        if cursor < shift_start:
            gaps.append({
                "from": timestamp_text(cursor),
                "until": timestamp_text(shift_start),
                "seconds": int((shift_start - cursor).total_seconds()),
            })
        cursor = min(end, max(cursor, shift_end))
    expected_seconds = int((end - start).total_seconds())
    return {
        "required_seconds": expected_seconds,
        "covered_seconds": expected_seconds - sum(gap["seconds"] for gap in gaps),
        "gaps": gaps,
    }


def review_runbook_staleness(data):
    as_of = date.fromisoformat(data["as_of"])
    runbooks = []
    for runbook in sorted(data["runbooks"], key=lambda item: item["id"]):
        threshold = data["max_test_age_days"][runbook["criticality"]]
        age_days, status = None, "untested"
        if runbook["last_tested"] is not None:
            age_days = (as_of - date.fromisoformat(runbook["last_tested"])).days
            if age_days < 0:
                status = "future_test"
            elif age_days > threshold:
                status = "stale"
            else:
                status = "current"
        runbooks.append({
            "id": runbook["id"],
            "owner_team": runbook["owner_team"],
            "age_days": age_days,
            "max_age_days": threshold,
            "status": status,
        })
    return {
        "runbooks": runbooks,
        "needs_review": sum(runbook["status"] != "current" for runbook in runbooks),
    }


def allocate_support_qa_sample(data):
    queues = data["queue_volumes"]
    target = data["sample_size"]
    minimum = data["min_per_queue"]
    if min([target, minimum, *queues.values()]) < 0:
        raise ValueError("Sample size, minimum, and queue volumes must be nonnegative")
    budget = min(target, sum(queues.values()))
    minimums = {name: min(minimum, volume) for name, volume in queues.items()}
    minima_fit = sum(minimums.values()) <= budget
    planned = minimums if minima_fit else dict.fromkeys(queues, 0)
    remaining = budget - sum(planned.values())
    if remaining:
        unplanned = {name: volume - planned[name] for name, volume in queues.items()}
        for name, units in _allocate_integer_share(remaining, unplanned).items():
            planned[name] += units
    return {
        "sample_by_queue": dict(sorted(planned.items())),
        "sampled_tickets": budget,
        "unfilled_sample_slots": target - budget,
        "meets_queue_minima": minima_fit,
    }


def assign_tickets_by_capacity(data):
    agents = {agent["id"]: agent for agent in data["agents"]}
    if len(agents) != len(data["agents"]):
        raise ValueError("Agent IDs must be unique")
    current_load = {agent_id: agent["current_units"] for agent_id, agent in agents.items()}
    assignments = []
    unassigned = []
    for ticket in sorted(data["tickets"], key=lambda item: (item["priority"], item["id"])):
        effort = ticket["effort_units"]
        if effort <= 0:
            raise ValueError("Ticket effort must be positive")
        eligible = [
            agent_id for agent_id, agent in agents.items()
            if ticket["skill"] in agent["skills"]
        ]
        with_capacity = [
            agent_id for agent_id in eligible
            if current_load[agent_id] + effort <= agents[agent_id]["capacity_units"]
        ]
        if not with_capacity:
            reason = "capacity" if eligible else "skill_gap"
            unassigned.append({"ticket": ticket["id"], "reason": reason})
            continue
        selected = min(
            with_capacity,
            key=lambda agent_id: (
                Fraction(current_load[agent_id] + effort, agents[agent_id]["capacity_units"]),
                agent_id,
            ),
        )
        current_load[selected] += effort
        assignments.append({"ticket": ticket["id"], "agent": selected})
    return {
        "assignments": assignments,
        "unassigned": unassigned,
        "final_load_units": dict(sorted(current_load.items())),
    }


def review_license_seats(data):
    as_of = date.fromisoformat(data["as_of"])
    products = []
    for product in sorted(data["products"], key=lambda item: item["name"]):
        reclaim, protected = [], []
        for seat in sorted(product["assignments"], key=lambda item: item["seat_id"]):
            assigned = date.fromisoformat(seat["assigned_on"])
            last_used = date.fromisoformat(seat["last_used_on"]) if seat["last_used_on"] else assigned
            if not assigned <= last_used <= as_of:
                raise ValueError(f"Inconsistent license dates for {seat['seat_id']}")
            if (as_of - last_used).days >= data["idle_days"]:
                (protected if seat.get("protected", False) else reclaim).append(seat["seat_id"])
        assigned_count = len(product["assignments"])
        spare = product["entitled_seats"] - assigned_count
        products.append({
            "name": product["name"],
            "entitled_seats": product["entitled_seats"],
            "assigned_seats": assigned_count,
            "available_seats": max(0, spare),
            "overage_seats": max(0, -spare),
            "reclaimable_seats": reclaim,
            "protected_idle_seats": protected,
        })
    return {"products": products}

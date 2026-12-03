import heapq
import json
from datetime import date, timedelta

from ._time import utc_timestamp


def deduplicate_ingested_rows(data):
    versions = {}
    winners = {}
    for row in data["rows"]:
        key = row["key"]
        version = (utc_timestamp(row["updated_at"]), row["ingest_seq"])
        previous = versions.setdefault((key, version), row)
        if previous != row:
            raise ValueError(f"Conflicting rows for the same version of {key}")
        if key not in winners or version > winners[key][0]:
            winners[key] = (version, row)
    return {
        "rows": [winners[key][1] for key in sorted(winners)],
        "duplicates_removed": len(data["rows"]) - len(winners),
    }


def diff_tracked_snapshots(data):
    def index(rows):
        by_id = {}
        for row in rows:
            if row["id"] in by_id:
                raise ValueError(f"Duplicate snapshot ID {row['id']}")
            by_id[row["id"]] = row
        return by_id

    before, after = index(data["before"]), index(data["after"])
    missing = object()
    tracked = sorted(set(data["tracked_fields"]))
    changes = []
    for row_id in sorted(before.keys() & after.keys()):
        changed = [
            field for field in tracked
            if before[row_id].get(field, missing) != after[row_id].get(field, missing)
        ]
        if changed:
            changes.append({"id": row_id, "fields": changed})
    return {
        "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "changed": changes,
    }


def audit_source_watermarks(data):
    as_of = utc_timestamp(data["as_of"])
    sources = []
    for name, source in sorted(data["sources"].items()):
        lag_seconds = None
        status = "missing"
        if source["latest_at"] is not None:
            lag_seconds = int((as_of - utc_timestamp(source["latest_at"])).total_seconds())
            if lag_seconds < 0:
                status = "future"
            elif lag_seconds > source["max_lag_minutes"] * 60:
                status = "stale"
            else:
                status = "fresh"
        sources.append({"source": name, "lag_seconds": lag_seconds, "status": status})
    return {"sources": sources, "ready": all(row["status"] == "fresh" for row in sources)}


def plan_partition_backfill(data):
    start = date.fromisoformat(data["from_date"])
    end = date.fromisoformat(data["until_date"])
    max_days = data["max_chunk_days"]
    if start >= end or max_days <= 0:
        raise ValueError("Use an increasing date window and positive chunk size")
    completed = {date.fromisoformat(item) for item in data["completed_dates"]}
    completed = sorted(day for day in completed if start <= day < end)
    chunks = []
    cursor = start
    for done in completed + [end]:
        while cursor < done:
            chunk_end = min(cursor + timedelta(days=max_days), done)
            chunks.append({
                "from_date": cursor.isoformat(),
                "until_date": chunk_end.isoformat(),
                "days": (chunk_end - cursor).days,
            })
            cursor = chunk_end
        if done < end:
            cursor = done + timedelta(days=1)
    return {
        "chunks": chunks,
        "days_to_process": (end - start).days - len(completed),
        "days_already_complete": len(completed),
    }


def reconcile_partition_counts(data):
    source, target = data["source_counts"], data["target_counts"]
    tolerance = data["tolerance_rows"]
    partitions = []
    for partition in sorted(source.keys() | target.keys()):
        source_count, target_count = source.get(partition), target.get(partition)
        delta = None
        if source_count is None:
            status = "target_only"
        elif target_count is None:
            status = "source_only"
        else:
            delta = target_count - source_count
            status = "in_sync" if abs(delta) <= tolerance else "mismatch"
        partitions.append({
            "partition": partition,
            "source_rows": source_count,
            "target_rows": target_count,
            "delta_rows": delta,
            "status": status,
        })
    return {
        "partitions": partitions,
        "reconciled": all(row["status"] == "in_sync" for row in partitions),
    }


def review_schema_drift(data):
    baseline, proposed = data["baseline"], data["proposed"]
    widenings = {("int32", "int64"), ("int32", "decimal"), ("int64", "decimal")}
    changes = []
    for field in sorted(baseline.keys() | proposed.keys()):
        previous, current = baseline.get(field), proposed.get(field)
        if previous is None:
            changes.append({"field": field, "change": "added", "breaking": not current["nullable"]})
        elif current is None:
            changes.append({"field": field, "change": "removed", "breaking": True})
        else:
            if previous["type"] != current["type"]:
                changes.append({
                    "field": field,
                    "change": "type",
                    "from": previous["type"],
                    "to": current["type"],
                    "breaking": (previous["type"], current["type"]) not in widenings,
                })
            if previous["nullable"] != current["nullable"]:
                changes.append({
                    "field": field,
                    "change": "nullable",
                    "from": previous["nullable"],
                    "to": current["nullable"],
                    "breaking": current["nullable"],
                })
    return {"changes": changes, "compatible": not any(change["breaking"] for change in changes)}


def schedule_batch_dependencies(data):
    jobs = {job["id"]: job for job in data["jobs"]}
    if len(jobs) != len(data["jobs"]):
        raise ValueError("Job IDs must be unique")
    dependents = {job_id: [] for job_id in jobs}
    remaining = {}
    for job_id, job in jobs.items():
        parents = set(job["depends_on"])
        if not parents <= jobs.keys():
            raise ValueError(f"Unknown prerequisites for {job_id}")
        remaining[job_id] = len(parents)
        for parent in parents:
            dependents[parent].append(job_id)

    ready = [job_id for job_id, count in remaining.items() if not count]
    heapq.heapify(ready)
    finished = {}
    path_parent = {}
    schedule = []
    while ready:
        job_id = heapq.heappop(ready)
        job = jobs[job_id]
        start_minute = job.get("release_minute", 0)
        if job["depends_on"]:
            parent = min(job["depends_on"], key=lambda item: (-finished[item], item))
            if finished[parent] >= start_minute:
                start_minute = finished[parent]
                path_parent[job_id] = parent
        finish_minute = start_minute + job["duration_minutes"]
        finished[job_id] = finish_minute
        schedule.append({
            "id": job_id,
            "start_minute": start_minute,
            "finish_minute": finish_minute,
        })
        for dependent in dependents[job_id]:
            remaining[dependent] -= 1
            if not remaining[dependent]:
                heapq.heappush(ready, dependent)

    path = []
    blocked = sorted(jobs.keys() - finished.keys())
    finish = None
    if not blocked:
        last = min(finished, key=lambda item: (-finished[item], item), default=None)
        finish = finished[last] if last is not None else 0
        while last is not None:
            path.append(last)
            last = path_parent.get(last)
    return {
        "schedule": sorted(schedule, key=lambda row: (row["start_minute"], row["id"])),
        "critical_path": list(reversed(path)),
        "finish_minute": finish,
        "deadline_slack_minutes": data["deadline_minute"] - finish if finish is not None else None,
        "blocked": blocked,
    }


def evaluate_data_quality_gate(data):
    results = []
    for rule in data["rules"]:
        failing = []
        seen = set()
        for index, row in enumerate(data["rows"]):
            value = row.get(rule["field"])
            if rule["check"] == "required":
                failed = value is None
            elif rule["check"] == "nonnegative_integer":
                failed = value is not None and (type(value) is not int or value < 0)
            elif rule["check"] == "unique":
                if value is None:
                    continue
                serialized = json.dumps(value, sort_keys=True, allow_nan=False)
                failed = serialized in seen
                seen.add(serialized)
            else:
                raise ValueError(f"Unknown check {rule['check']}")
            if failed:
                failing.append(index)
        results.append({
            "id": rule["id"],
            "failing_row_indices": failing,
            "failure_count": len(failing),
            "passed": len(failing) <= rule["max_failures"],
        })
    return {"passed": all(result["passed"] for result in results), "rules": results}

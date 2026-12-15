"""Evaluate a local release bundle and return an exit code suitable for CI."""

import argparse
import json
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

from packs.release.projects import release_gate


_RESULT_MARKERS = {"failure": "failures", "error": "errors", "skipped": "skipped"}
_IDENTITY = ("build_id", "artifact_digest")


def _json_object(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError(f"duplicate JSON key {key!r}")
        record[key] = value
    return record


def _invalid_constant(value):
    raise ValueError(f"invalid JSON number {value}")


def _mapping(value, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _array(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a JSON array")
    return value


def _nonnegative(value, label):
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a nonnegative integer")
    return value


def read_json(path):
    try:
        record = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_json_object, parse_constant=_invalid_constant)
    except ValueError as error:
        raise ValueError(f"{path.name}: {error}") from error
    return _mapping(record, path.name)


def _suite_totals(suite, inherited, identities):
    properties = {}
    for item in suite.findall("./properties/property"):
        key = item.get("name")
        if key not in _IDENTITY:
            continue
        value = item.get("value")
        if not value or value != value.strip() or key in properties:
            raise ValueError(f"invalid or duplicate JUnit {key} property")
        if key in inherited and inherited[key] != value:
            raise ValueError(f"JUnit {key} differs between suites")
        properties[key] = value
    scope = {**inherited, **properties}
    counts = dict.fromkeys(("tests", *_RESULT_MARKERS.values()), 0)
    cases = suite.findall("./testcase")
    if cases:
        if any(key not in scope for key in _IDENTITY):
            raise ValueError("JUnit testcase suite has no complete build identity")
        identities.add(tuple(scope[key] for key in _IDENTITY))
    for case in cases:
        if not (case.get("name") or "").strip():
            raise ValueError("JUnit testcase requires a name")
        markers = [_RESULT_MARKERS[child.tag] for child in case if child.tag in _RESULT_MARKERS]
        if len(markers) > 1:
            raise ValueError("JUnit testcase contains multiple result elements")
        counts["tests"] += 1
        if markers:
            counts[markers[0]] += 1
    for child in suite.findall("./testsuite"):
        nested = _suite_totals(child, scope, identities)
        for key in counts:
            counts[key] += nested[key]
    for key, counted in counts.items():
        declared = suite.get(key)
        if declared is not None and (not declared.isascii() or not declared.isdecimal() or int(declared) != counted):
            raise ValueError(f"JUnit declared {key} does not match testcase evidence")
    if not cases and all(key in scope for key in _IDENTITY):
        identities.add(tuple(scope[key] for key in _IDENTITY))
    return counts


def junit_summary(path):
    root = ET.parse(path).getroot()
    if root.tag not in {"testsuite", "testsuites"}:
        raise ValueError("expected a JUnit testsuite or testsuites root")
    identities = set()
    counts = _suite_totals(root, {}, identities)
    if len(identities) != 1:
        raise ValueError("JUnit evidence requires one consistent build identity")
    build_id, artifact_digest = next(iter(identities))
    return {"build_id": build_id, "artifact_digest": artifact_digest, **counts}


def deployment_summary(record, container_name):
    if record.get("kind") != "Deployment" or record.get("apiVersion") != "apps/v1":
        raise ValueError("expected apps/v1 Deployment")
    if not isinstance(container_name, str) or not container_name.strip():
        raise ValueError("policy container must be a nonempty string")
    spec = _mapping(record["spec"], "Deployment spec")
    meta = _mapping(record["metadata"], "Deployment metadata")
    status = _mapping(record.get("status", {}), "Deployment status")
    template = _mapping(spec["template"], "Deployment template")
    pod_spec = _mapping(template["spec"], "Deployment pod spec")
    containers = _array(pod_spec["containers"], "Deployment containers")
    images = []
    for raw_container in containers:
        container = _mapping(raw_container, "container")
        if container["name"] == container_name:
            images.append(container["image"])
    if len(images) != 1 or not isinstance(images[0], str) or images[0].count("@") != 1:
        raise ValueError("expected a unique container image pinned by digest")
    repository, digest = images[0].split("@")
    if not repository or any(char.isspace() for char in repository):
        raise ValueError("container image requires a nonempty repository")

    conditions = {}
    for raw_condition in _array(status.get("conditions", []), "Deployment conditions"):
        condition = _mapping(raw_condition, "Deployment condition")
        kind = condition["type"]
        state = condition["status"]
        if not isinstance(kind, str) or not kind or kind in conditions or state not in ("True", "False", "Unknown"):
            raise ValueError("Deployment conditions require unique types and valid statuses")
        conditions[kind] = condition
    progressing = conditions.get("Progressing", {})
    replica_failure = conditions.get("ReplicaFailure", {})
    desired = _nonnegative(spec.get("replicas", 1), "Deployment desired replicas")
    total = _nonnegative(status.get("replicas", 0), "Deployment total replicas")
    available_replicas = _nonnegative(status.get("availableReplicas", 0), "Deployment available replicas")
    available = conditions.get("Available", {}).get("status") == "True"
    deadline_exceeded = progressing.get("status") == "False" and progressing.get("reason") == "ProgressDeadlineExceeded"
    failed = replica_failure.get("status") == "True"
    complete = available and total == desired == available_replicas and not deadline_exceeded and not failed
    return {
        "namespace": meta["namespace"],
        "artifact_digest": digest,
        "generation": meta["generation"],
        "observed_generation": status.get("observedGeneration", 0),
        "desired_replicas": desired,
        "updated_replicas": status.get("updatedReplicas", 0),
        "available_replicas": available_replicas,
        "condition": "AVAILABLE" if complete else "INCOMPLETE",
    }


def jenkins_summary(build):
    number = _nonnegative(build["number"], "Jenkins build number")
    if number == 0:
        raise ValueError("Jenkins build number must be positive")
    building = build.get("building", False)
    if type(building) is not bool:
        raise ValueError("Jenkins building flag must be boolean")
    parameters = []
    for raw_action in _array(build.get("actions", []), "Jenkins actions"):
        action = _mapping(raw_action, "Jenkins action")
        for raw_parameter in _array(action.get("parameters", []), "Jenkins parameters"):
            parameter = _mapping(raw_parameter, "Jenkins parameter")
            if parameter.get("name") == "ARTIFACT_DIGEST":
                parameters.append(parameter["value"])
    if len(parameters) != 1:
        raise ValueError("build requires one ARTIFACT_DIGEST parameter")
    return {"build_id": str(number), "result": "RUNNING" if building else build["result"], "artifact_digest": parameters[0]}


def _read_optional(path, read):
    try:
        return read(path)
    except FileNotFoundError:
        return None


def load_bundle(directory):
    policy = read_json(directory / "policy.json")
    bundle = {"policy": _mapping(policy["gate"], "gate policy"), "candidate_digest": policy["candidate_digest"]}
    build = _read_optional(directory / "jenkins.json", read_json)
    junit = _read_optional(directory / "junit.xml", junit_summary)
    deployment = _read_optional(directory / "deployment.json", read_json)
    canary = _read_optional(directory / "canary.json", read_json)
    if build is not None:
        bundle["jenkins"] = jenkins_summary(build)
    if junit is not None:
        bundle["junit"] = junit
    if deployment is not None:
        bundle["rollout"] = deployment_summary(deployment, policy["container"])
    if canary is not None:
        bundle["canary"] = canary
    return bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        decision = release_gate(load_bundle(args.directory))
    except (ValueError, OSError, KeyError, TypeError, ET.ParseError) as error:
        print(f"Invalid evidence: {error}", file=sys.stderr)
        return 2
    print(json.dumps(decision, indent=2))
    return 0 if decision["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

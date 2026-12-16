"""Compare recorded Windows control evidence against named local baselines."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,79}\Z")


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=unique_pairs)


def token(value, where):
    if not isinstance(value, str) or not TOKEN.fullmatch(value):
        raise ValueError(f"{where}: expected a non-empty identifier")
    return value


def shape(value, keys, where):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"{where}: expected fields {', '.join(keys)}")
    return value


def mapping(value, where):
    if not isinstance(value, dict):
        raise ValueError(f"{where}: expected an object")
    return value


def expected_type(value):
    return type(value) in (bool, int, str)


def load_profiles(doc):
    profiles = mapping(shape(doc, ("profiles",), "baseline")["profiles"], "profiles")
    if not profiles:
        raise ValueError("at least one profile is required")
    for profile, rules in profiles.items():
        token(profile, "profile")
        if not isinstance(rules, list) or not rules:
            raise ValueError(f"{profile}: expected a non-empty rule list")
        ids = set()
        for rule in rules:
            shape(rule, ("id", "field", "op", "expected"), profile)
            rid = token(rule["id"], "rule id")
            token(rule["field"], rid)
            if rid in ids:
                raise ValueError(f"{profile}: duplicate rule {rid}")
            ids.add(rid)
            op, expected = rule["op"], rule["expected"]
            if (op not in ("eq", "gte") or not expected_type(expected)
                    or (op == "gte" and type(expected) is not int)):
                raise ValueError(f"{rid}: invalid operator or expected value")
    return profiles


def audit(profiles, doc):
    hosts = shape(doc, ("hosts",), "snapshot")["hosts"]
    if not isinstance(hosts, list) or not hosts:
        raise ValueError("expected at least one host")
    counts = dict(pass_count=0, fail_count=0, unknown_count=0)
    results = []
    seen = set()
    for host in hosts:
        shape(host, ("id", "profile", "evidence"), "host")
        hid = token(host["id"], "host id")
        profile = token(host["profile"], hid)
        key = hid.casefold()
        if key in seen:
            raise ValueError(f"duplicate host id: {hid}")
        seen.add(key)
        if profile not in profiles:
            raise ValueError(f"{hid}: unknown profile {profile}")
        evidence = mapping(host["evidence"], hid)
        checks = []
        for rule in profiles[profile]:
            field, op, goal = rule["field"], rule["op"], rule["expected"]
            if field not in evidence or evidence[field] is None:
                status, reason = "unknown", "missing evidence"
            elif type(evidence[field]) is not type(goal):
                status, reason = "unknown", "wrong evidence type"
            else:
                observed = evidence[field]
                matched = observed == goal if op == "eq" else observed >= goal
                status = "pass" if matched else "fail"
                reason = "meets baseline" if matched else "outside baseline"
            counts[status + "_count"] += 1
            checks.append(dict(id=rule["id"], field=field, status=status, reason=reason))
        results.append(dict(id=hid, profile=profile, checks=checks))
    return dict(counts=counts, hosts=results)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("snapshot")
    parser.add_argument("--json", action="store_true", help="emit machine-readable results")
    args = parser.parse_args(argv)
    try:
        result = audit(load_profiles(read(args.baseline)), read(args.snapshot))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"audit: {exc}", file=sys.stderr)
        return 2
    counts = result["counts"]
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for host in result["hosts"]:
            print(f"{host['id']} ({host['profile']})")
            for check in host["checks"]:
                print(f"  {check['status'].upper():7} {check['id']}: {check['reason']}")
        print("Summary: {pass_count} passed, {fail_count} failed, "
              "{unknown_count} unknown".format(**counts))
    return int(bool(counts["fail_count"] or counts["unknown_count"]))


if __name__ == "__main__":
    sys.exit(main())

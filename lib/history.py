"""Compare original host evidence across audit cycles. No network or host probes."""
from collections import Counter
from datetime import timedelta
import hashlib
import re

import edge
from edge import require
import fleet

ARCHIVE = "ztna-edge/cycle-1"
SCHEMA = "ztna-edge/history-1"
SUFFIX = ".cycle.json"
STATES = ("new", "reopened", "first", "ongoing", "unverified", "gap", "resolved")
ACTIVE = ("new", "reopened", "first", "ongoing")
LABELS = {"new": "New", "reopened": "Reopened", "first": "First observed",
          "ongoing": "Ongoing", "unverified": "Unverified", "gap": "Evidence gap",
          "resolved": "Resolved"}
REASONS = {
    "missing": "Collect a current snapshot from this server.",
    "stale": "Replace the expired snapshot with a fresh collection.",
    "policy": "Check which policy the server used against the approved inventory.",
    "platform": "Confirm the platform recorded in the inventory.",
    "reused": "A previous or older timestamp was received. Collect fresh evidence.",
    "unknown": "Check local permissions and tool availability, then collect the result again.",
    "skip": "Check whether this control belongs in the approved policy.",
}
CATALOG = dict(fleet.CHECKS, report=("Evidence", "Host snapshot", "Verify the host snapshot."))
# Order exposure controls before availability checks within each change category.
PRIORITY = ("ssh", "firewall", "ports", "ingress", "routes", "mesh", "connector", "docker", "report")


def name(at):
    return at.strftime("%Y%m%dT%H%M%SZ") + SUFFIX


def checksum(value):
    return hashlib.sha256(edge.serialized(value)).hexdigest()


def pack(now, expected, reports, trust):
    """Archive only pseudonymous evidence. Never persist key files or policy contents."""
    body = {"schema": ARCHIVE, "time": fleet.stamp(now), "trust": trust,
            "inventory": sorted(expected), "reports": reports}
    return {**body, "sha256": checksum(body)}


def unpack(path, expected, keys, now):
    data = fleet.read_json(path, limit=16 * 1024 * 1024)
    edge.fields(data, "schema time inventory reports trust sha256", "cycle")
    require(data["schema"] == ARCHIVE, "Unsupported cycle schema.")
    digest = data.pop("sha256")
    require(digest == checksum(data), "Cycle checksum mismatch.")
    at = fleet.parse_time(data["time"])
    require(name(at) == path.name and at <= now, "Cycle name, UTC time or reporting clock is invalid.")
    require(data["trust"] == ("verified" if keys is not None else "unsigned"),
            "Select the same signature mode for every cycle.")
    require(data["inventory"] == sorted(expected), "Cycle and inventory must contain the same node IDs.")
    reports = data["reports"]
    require(isinstance(reports, dict) and set(reports).issubset(expected), "Invalid cycle node set.")
    for node, report in reports.items():
        require(isinstance(report, dict) and report.get("node") == node, "Inconsistent report identity.")
        key = fleet.key_bytes(keys / (node + ".key")) if keys is not None else None
        fleet.verify(report, at, key)
    return at, reports


def load(directory, expected, keys, now, limit):
    require(directory.is_dir() and not directory.is_symlink(), "Supply a trusted cycle directory.")
    require(2 <= limit <= 90, "Use --last between 2 and 90 cycles.")
    if keys is not None:
        require(keys.is_dir() and not keys.is_symlink(), "Supply a trusted key directory.")
    paths = sorted(directory.glob("*" + SUFFIX))
    require(len(paths) >= 2, "Save at least two cycles with fleet --archive before comparing.")
    require(all(re.fullmatch(r"\d{8}T\d{6}Z\.cycle\.json", p.name) for p in paths),
            "Invalid cycle filename.")
    paths = paths[-limit:]
    require(len(paths) * len(expected) <= 30000, "Report too large. Select fewer cycles with --last.")
    for path in paths:
        yield unpack(path, expected, keys, now)


def next_state(previous, signal):
    """Unknown values never clear previously confirmed drift."""
    old = previous.get("last")
    if signal == "drift":
        if old == "drift":
            return "ongoing"
        if old == "ok":
            return "reopened" if previous.get("ever") else "new"
        return "first"
    if signal == "ok":
        return "resolved" if old == "drift" else None
    return "unverified" if old == "drift" else "gap"


def transition(memory, node, control, signal, when, report_gap=False):
    state = memory.setdefault((node, control), {})
    kind = next_state(state, signal)
    prior = state.get("last")
    if signal == "drift":
        if prior != "drift":
            state.update(first=when, observations=0)
        state.update(ever=True, seen=when)
        state["observations"] += 1
    if signal in ("ok", "drift"):
        state.update(last=signal)
    if kind is None or (report_gap and kind == "gap"):
        return None
    return {"node": node, "check": control, "kind": kind, "signal": signal,
            "previous": prior, "first": state.get("first") if kind != "gap" else None,
            "last": state.get("seen") if kind != "gap" else None,
            "observations": state.get("observations", 0) if kind != "gap" else 0}


def analyze(cycles, expected, now, hours=24, trust="unsigned"):
    """Use each archive's own clock, except the last, whose age is checked at render time."""
    memory, times, series = {}, {}, []
    iterator = iter(cycles)
    current = next(iterator, None)
    require(current is not None, "No audit cycles.")
    while current is not None:
        at, reports = current
        current = next(iterator, None)
        require(at <= now and (current is None or current[0] > at), "Cycles must increase in UTC order.")
        reused = set()
        for node, report in reports.items():
            observed = fleet.parse_time(report["time"])
            if node in times and observed <= times[node]:
                reused.add(node)
            else:
                times[node] = observed
        fresh = {n: r for n, r in reports.items() if n not in reused}
        result = fleet.build(expected, fresh, at if current else now, hours, trust)
        cases = []
        for row in result["nodes"]:
            node = row["node"]
            if node in reused:
                row["flags"].append("reused")
                row["status"] = "unknown"
                row["time"] = reports[node]["time"]
            reason = next(iter(row["flags"]), None)
            if row["status"] == "missing":
                reason = "missing"
            # A server-wide gap is counted once, plus any earlier unresolved checks.
            if reason:
                cases.append({"node": node, "check": "report", "kind": "gap", "signal": reason,
                              "previous": None, "first": None, "last": None, "observations": 0})
            for key in fleet.CHECKS:
                value = reason or row["checks"][key]
                if value == "skip":
                    continue
                change = transition(memory, node, key, value, row["time"], bool(reason))
                if change:
                    cases.append(change)
        cases.sort(key=lambda c: (STATES.index(c["kind"]), PRIORITY.index(c["check"]), c["node"]))
        by_kind = Counter(c["kind"] for c in cases)
        by_status = Counter(r["status"] for r in result["nodes"])
        counts = {k: by_kind[k] for k in STATES}
        counts["open"] = sum(counts[k] for k in ACTIVE)
        series.append({"at": fleet.stamp(at), "counts": counts, "findings": cases,
                       "hosts": {r["node"]: {key: r[key] for key in ("status", "checks", "time", "flags")}
                                 for r in result["nodes"]},
                       "servers": {k: by_status[k] for k in fleet.GROUPS},
                       "exit_code": fleet.gate(by_status)})
    require(len(series) >= 2, "At least two audit cycles are required.")
    return {"schema": SCHEMA, "time": fleet.stamp(now), "trust": trust, "max_hours": hours,
            "platforms": {node: val[0] for node, val in sorted(expected.items())},
            "exit_code": series[-1]["exit_code"], "cycles": series}


def action(item):
    if item["kind"] == "resolved":
        return "A subsequent check passed. Retain the evidence."
    if item["signal"] == "unknown" and item["check"] == "ingress":
        return "Run the opt-in remote check and verify permission to read tunnel settings."
    return REASONS.get(item["signal"], CATALOG[item["check"]][2])


def markdown(data):
    cycle = data["cycles"][-1]
    n = cycle["counts"]
    hosts = cycle["servers"]
    origin = {"demo": "Synthetic demo", "verified": "HMAC required", "unsigned": "Unsigned"}[data["trust"]]
    lines = ["# ZTNA Edge fleet review", "", f"{origin} · {cycle['at']} · {len(data['cycles'])} cycles", "",
             f"**{hosts['ok']} of {len(data['platforms'])} servers in policy**. "
             f"{n['open']} confirmed open checks, {n['unverified']} awaiting evidence, "
             f"{n['gap']} evidence gaps and {n['resolved']} confirmed fixes.", "",
             "| Server | Control | Change | First drift (UTC) | Next step |",
             "| --- | --- | --- | --- | --- |"]
    for item in cycle["findings"]:
        lines.append(f"| {item['node']} | {CATALOG[item['check']][1]} | {LABELS[item['kind']]} "
                     f"| {item['first'] or '—'} | {action(item)} |")
    if not cycle["findings"]:
        lines.append("| — | — | No findings | — | Continue routine collection. |")
    lines += ["", "Counts are per check. A host-wide evidence gap counts once. "
              "The history window starts at " + data["cycles"][0]["at"] + ".",
              "", f"Latest evidence assessed at {data['time']} with a {data['max_hours']}-hour limit.", ""]
    return "\n".join(lines)


def demo(now):
    """Fourteen synthetic daily captures. The last matches the original fleet demo."""
    expected, latest = fleet.demo_inputs(now)
    cycles = []
    for day in range(13):
        at = now - timedelta(days=13-day)
        reports = {}
        for node, (platform, cfg) in expected.items():
            checks = dict.fromkeys(fleet.CHECKS, "ok")
            if not cfg["cloudflare"]:
                checks.update(connector="skip", ingress="skip")
            if node == "islamabad-01":
                if 2 <= day <= 4:
                    checks["ingress"] = "drift"
            if node == "lahore-02" and day >= 8:
                checks["firewall"] = "drift"
            if node == "london-01" and day >= 10:
                checks["routes"] = "drift"
            if node == "karachi-01" and day in (0, 1, 9, 10, 11, 12):
                checks["ssh"] = "drift"
            if node == "multan-01" and day >= 11:
                checks["docker"] = "drift"
            if node == "amsterdam-01" and day < 4:
                checks["ports"] = "drift"
            if node == "dubai-01" and 3 <= day <= 7:
                checks["mesh"] = "unknown"
            if node == "frankfurt-01" and day in (0, 1, 2, 6):
                checks["connector"] = "drift"
            if node == "rawalpindi-01" and day in (0, 1, 2, 3, 4, 8, 9):
                checks["ingress"] = "drift"
            if node == "karachi-03" and day in (0, 1, 3, 5, 9):
                continue
            # Leave room for the intentionally stale final Dubai snapshot.
            if node == "dubai-01" and day == 12:
                continue
            reports[node] = fleet.snapshot(node, platform, cfg, checks, at - timedelta(minutes=15))
        cycles.append((at, reports))
    return analyze(cycles + [(now, latest)], expected, now, trust="demo")

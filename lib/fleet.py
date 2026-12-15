"""Portable, strictly validated evidence and expected-inventory comparison."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

import edge
from edge import require

CHECKS = {
    "ssh": ("SSH", "Key-only SSH policy", "Review the SSH configuration and test key access from a second session."),
    "firewall": ("Firewall", "Management source", "Compare the approved source with the inbound rule and default policy."),
    "docker": ("Engine", "Docker service", "Inspect the Docker service state and its most recent startup errors."),
    "ports": ("Ports", "Loopback port bindings", "Review published container ports. Bind private origins to loopback."),
    "mesh": ("Mesh", "Tailnet connection", "Check device approval, authentication and the Tailscale service."),
    "routes": ("Routes", "Advertised routes", "Compare the local advertisements and exit flag with the approved policy."),
    "connector": ("Tunnel", "Connector service", "Inspect the connector service and its protected token file."),
    "ingress": ("Ingress", "Cloudflare ingress", "Check the remote rules, Access settings and final 404 fallback."),
}
STATES = ("ok", "drift", "unknown", "skip")
GROUPS = ("drift", "missing", "stale", "unknown", "ok")
NODE = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
TIMESTAMP = "%Y-%m-%dT%H:%M:%SZ"
SCHEMA = "ztna-edge/audit-1"
PLATFORMS = ("ubuntu", "windows")


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def stamp(now):
    return now.astimezone(timezone.utc).strftime(TIMESTAMP)


def parse_time(value):
    require(isinstance(value, str), "Invalid UTC time.")
    try:
        result = datetime.strptime(value, TIMESTAMP).replace(tzinfo=timezone.utc)
    except ValueError:
        raise edge.PolicyError("Expected a UTC timestamp with seconds.") from None
    require(stamp(result) == value, "Noncanonical timestamp.")
    return result


def read_json(path, limit=1024 * 1024):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit,
            "Input must be a bounded regular file.")
    return json.loads(path.read_text("utf-8-sig"), object_pairs_hook=edge.no_duplicates)


def node_id(value):
    edge.matches(value, NODE, "node ID (lowercase DNS label)")
    require(not re.fullmatch(r"con|prn|aux|nul|com[1-9]|lpt[1-9]", value), "Reserved node ID.")
    return value


def key_bytes(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 128,
            "A protected signing key is required for each reporting node.")
    if os.name != "nt":
        info = path.stat()
        require(info.st_uid == os.geteuid() and not stat.S_IMODE(info.st_mode) & 0o077,
                "Audit keys must be private and owned by the invoking user.")
    key = path.read_text("ascii").strip()
    edge.matches(key, r"[0-9a-fA-F]{64}", "32-byte hexadecimal signing key")
    return bytes.fromhex(key)


def policy_id(cfg):
    return hashlib.sha256(edge.serialized(cfg)).hexdigest()


def mac(report, key):
    body = {k: v for k, v in report.items() if k != "hmac"}
    return hmac.new(key, edge.serialized(body), hashlib.sha256).hexdigest()


def snapshot(node, platform, cfg, checks, now, key=None):
    data = {"schema": SCHEMA, "node": node_id(node), "platform": platform, "time": stamp(now),
            "policy": policy_id(cfg), "checks": checks, "hmac": None}
    if key is not None:
        data["hmac"] = mac(data, key)
    verify(data, now, key)
    verify_scope(data, cfg)
    return data


def verify(data, now, key=None):
    edge.fields(data, "schema node platform time policy checks hmac", "report")
    node_id(data["node"])
    require(data["schema"] == SCHEMA and data["platform"] in PLATFORMS, "Unsupported report version or OS.")
    edge.matches(data["policy"], r"[a-f0-9]{64}", "policy fingerprint")
    if key is not None:
        edge.matches(data["hmac"], r"[a-f0-9]{64}", "signature")
        require(hmac.compare_digest(mac(data, key), data["hmac"]), "Report signature mismatch.")
    else:
        require(data["hmac"] is None, "Signed report supplied without --keys.")
    require(parse_time(data["time"]) <= now + timedelta(minutes=5), "Report clock too far in the future.")
    checks = data["checks"]
    edge.fields(checks, " ".join(CHECKS), "checks")
    require(all(v in STATES for v in checks.values()), "Unrecognized check result.")
    require(all(checks[k] != "skip" for k in ("ssh", "firewall", "docker", "ports")),
            "Required host check was skipped.")


def verify_scope(data, cfg):
    for feature, ids in (("tailscale", ("mesh", "routes")), ("cloudflare", ("connector", "ingress"))):
        require(all((data["checks"][k] == "skip") == (cfg[feature] is None) for k in ids),
                "Skipped checks disagree with the approved policy.")


def inventory(path):
    entries = read_json(path)
    require(isinstance(entries, dict) and 1 <= len(entries) <= 2000, "Expected 1 to 2000 inventory nodes.")
    base = path.resolve().parent
    policies = {}
    expected = {}
    for node, info in entries.items():
        node_id(node)
        edge.fields(info, "platform config", "inventory item")
        require(info["platform"] in PLATFORMS, "Expected ubuntu or windows.")
        name = info["config"]
        edge.matches(name, r"[A-Za-z0-9_./-]+\.json", "relative policy filename")
        cfg_path = (base / name).resolve()
        require(not Path(name).is_absolute() and cfg_path.is_relative_to(base),
                "Policies must be under the inventory directory.")
        if cfg_path not in policies:
            policies[cfg_path] = edge.validate(read_json(cfg_path))
        expected[node] = (info["platform"], policies[cfg_path])
    return expected


def load_reports(folder, expected, keys, now):
    require(folder.is_dir(), "Supply a directory of *.audit.json files.")
    if keys is not None:
        require(keys.is_dir(), "Key directory does not exist.")
    reports = {}
    for path in folder.glob("*.audit.json"):
        data = read_json(path, limit=8192)
        require(isinstance(data, dict), "Expected a JSON report.")
        node = node_id(data.get("node"))
        require(node in expected, "Report from a node outside the inventory.")
        require(node not in reports, f"Multiple reports for {node}. Keep one current snapshot per node.")
        key = key_bytes(keys / (node + ".key")) if keys else None
        verify(data, now, key)
        reports[node] = data
    return reports


def status(checks):
    for state in ("drift", "unknown"):
        if state in checks.values():
            return state
    return "ok"


def gate(groups):
    if "drift" in groups:
        return 2
    return 3 if any(item != "ok" for item in groups) else 0


def build(expected, reports, now, hours=24, trust="unsigned"):
    require(1 <= hours <= 8760, "Maximum age must be between 1 and 8760 hours.")
    rows = []
    for node, (platform, cfg) in expected.items():
        row = {"node": node, "platform": platform, "observed": None, "time": None, "age": None,
               "checks": {}, "status": "missing", "flags": []}
        rows.append(row)
        data = reports.get(node)
        if data is None:
            continue
        age = max(0, int((now - parse_time(data["time"])).total_seconds()))
        row.update(observed=data["platform"], checks=data["checks"], time=data["time"], age=age)
        if data["platform"] != platform:
            row["flags"].append("platform")
        if data["policy"] != policy_id(cfg):
            row["flags"].append("policy")
        else:
            verify_scope(data, cfg)
        row["status"] = "drift" if row["flags"] else status(data["checks"])
        if age > hours * 3600:
            row["flags"].append("stale")
            if row["status"] != "drift":
                row["status"] = "stale"
    rows.sort(key=lambda r: (GROUPS.index(r["status"]), r["node"]))
    counts = Counter(row["status"] for row in rows)
    return {"schema": "ztna-edge/fleet-1", "time": stamp(now), "max_hours": hours, "trust": trust,
            "counts": {g: counts[g] for g in GROUPS}, "exit_code": gate(counts),
            "nodes": rows}


def demo_inputs(now):
    """Synthetic fixtures pass through the same policy and freshness comparisons as fleet data."""
    gateway = edge.validate(read_json(Path(__file__).resolve().parents[1] / "examples/gateway.json"))
    basic = dict(gateway, cloudflare=None)
    expected, reports = {}, {}
    cases = [
        ("islamabad-01", "ubuntu", 4, {"ports": "drift", "ingress": "drift"}),
        ("lahore-02", "windows", 11, {"firewall": "drift"}),
        ("karachi-03", "ubuntu", None, {}),
        ("dubai-01", "ubuntu", 1840, {}),
        ("london-01", "windows", 37, {"routes": "unknown"}),
        ("amsterdam-01", "ubuntu", 5, {}),
        ("frankfurt-01", "windows", 19, {}),
        ("karachi-01", "ubuntu", 45, {}),
        ("lahore-01", "ubuntu", 76, {}),
        ("multan-01", "windows", 8, {}),
        ("rawalpindi-01", "ubuntu", 9, {}),
        ("singapore-01", "ubuntu", 16, {}),
    ]
    for node, platform, age, overrides in cases:
        cfg = basic if node in ("lahore-02", "amsterdam-01", "multan-01") else gateway
        expected[node] = (platform, cfg)
        if age is None:
            continue
        checks = dict.fromkeys(CHECKS, "ok")
        if not cfg["cloudflare"]:
            checks.update(connector="skip", ingress="skip")
        checks.update(overrides)
        reports[node] = snapshot(node, platform, cfg, checks, now - timedelta(minutes=age))
    return expected, reports


def demo(now):
    expected, reports = demo_inputs(now)
    return build(expected, reports, now, trust="demo")

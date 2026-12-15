#!/usr/bin/env python3
"""Collect local configuration evidence, compare a fleet, or generate an offline demo."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE / "lib"))
import edge
import fleet
import probes


def write_report(path, content, suffix):
    edge.require(path.name.endswith(suffix), f"Output must end in {suffix}.")
    edge.require(not path.is_symlink() and not path.exists(), "Output exists. Use a new report path.")
    # Exclusive creation prevents accidental overwrites, including concurrent invocations.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(content)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def render(data):
    template = (BASE / "lib" / "report.html").read_text(encoding="utf-8")
    payload = json.dumps({"fleet": data, "catalog": fleet.CHECKS}, ensure_ascii=True,
                         separators=(",", ":"), allow_nan=False)
    return template.replace("__EDGE_DATA__", payload.replace("<", r"\u003c").replace(">", r"\u003e")
                            .replace("&", r"\u0026")).encode("utf-8")


def collect(args):
    if not probes.WIN:
        edge.require(sys.platform.startswith("linux") and os.geteuid() == 0, "Run collect as root on Ubuntu.")
        edge.require('ID=ubuntu' in Path("/etc/os-release").read_text().splitlines(), "Expected Ubuntu.")
    else:
        import ctypes
        edge.require(ctypes.windll.shell32.IsUserAnAdmin(), "Use an elevated Windows console.")
    fleet.node_id(args.node)
    cfg = edge.validate(fleet.read_json(args.config), live=True)
    edge.require(not args.remote or cfg["cloudflare"], "Remote checks require cloudflare in the policy.")
    key = fleet.key_bytes(args.sign_key) if args.sign_key else None
    checks = probes.collect(cfg, args.remote)
    data = fleet.snapshot(args.node, probes.PLATFORM, cfg, checks, fleet.utc_now(), key)
    if args.out:
        write_report(args.out, edge.serialized(data), ".audit.json")
    for name, state in checks.items():
        print(f"{state.upper():8} {fleet.CHECKS[name][1]}")
    return fleet.gate([fleet.status(checks)])


class AuditParser(argparse.ArgumentParser):
    def error(self, message):
        # Exit 2 is reserved for verified configuration drift.
        raise edge.PolicyError("Invalid arguments. See audit.py --help.")


def parser():
    root = AuditParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    host = sub.add_parser("collect", help="Read the local host and compare it with the supplied policy")
    host.add_argument("--config", type=Path, required=True)
    host.add_argument("--node", required=True, help="Inventory ID, e.g. branch-01")
    host.add_argument("--out", type=Path, help="New *.audit.json file")
    host.add_argument("--sign-key", type=Path, help="Private file containing 32 random bytes in hex")
    host.add_argument("--remote", action="store_true", help="Also GET the configured Cloudflare ingress")
    group = sub.add_parser("fleet", help="Check a directory of audit snapshots against an inventory")
    group.add_argument("directory", type=Path)
    group.add_argument("--inventory", type=Path, required=True)
    group.add_argument("--keys", type=Path, help="Require HMAC for every snapshot, using NODE.key files")
    group.add_argument("--max-hours", type=int, default=24)
    demo = sub.add_parser("demo", help="Create a standalone synthetic fleet report with no live checks")
    for cmd in (group, demo):
        cmd.add_argument("--html", type=Path, help="New offline .html report", required=cmd is demo)
        cmd.add_argument("--json-out", type=Path, help="New *.fleet.json summary")
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    if args.command == "collect":
        return collect(args)
    now = fleet.utc_now()
    if args.command == "demo":
        data = fleet.demo(now)
    else:
        expected = fleet.inventory(args.inventory)
        reports = fleet.load_reports(args.directory, expected, args.keys, now)
        data = fleet.build(expected, reports, now, args.max_hours, "verified" if args.keys else "unsigned")
    if args.html:
        write_report(args.html, render(data), ".html")
    if args.json_out:
        write_report(args.json_out, edge.serialized(data), ".fleet.json")
    print(f"FLEET    {len(data['nodes'])} expected | {data['trust']} | {data['time']}")
    print("         " + "   ".join(f"{k}={n}" for k, n in data["counts"].items()))
    for row in data["nodes"]:
        if row["status"] != "ok":
            issues = row["flags"] + [k for k, v in row["checks"].items() if v in ("drift", "unknown")]
            print(f"{row['status'].upper():8} {row['node']:24} {' '.join(issues)}")
    # Demo is a rendering command. It must never be used as a compliance gate.
    return 0 if args.command == "demo" else data["exit_code"]


if __name__ == "__main__":
    try:
        code = main()
    except edge.PolicyError as exc:
        sys.exit(f"ERROR    {exc}")
    except (OSError, ValueError, TypeError, RecursionError):
        sys.exit("ERROR    Invalid input or file access. Check paths, permissions and JSON.")
    sys.exit(code)

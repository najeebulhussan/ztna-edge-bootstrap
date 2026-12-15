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
import history
import probes


def check_output(path, suffix):
    edge.require(path.name.endswith(suffix), f"Output must end in {suffix}.")
    edge.require(not path.is_symlink() and not path.exists(), "Output exists. Use a new report path.")
    edge.require(path.parent.is_dir(), "Output directory does not exist.")


def write_report(path, content, suffix):
    check_output(path, suffix)
    # Exclusive creation prevents accidental overwrites, including concurrent invocations.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(content)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def render(data):
    trends = data["schema"] == history.SCHEMA
    template = (BASE / "lib" / ("history.html" if trends else "report.html")).read_text(encoding="utf-8")
    fields = {"fleet": data, "catalog": history.CATALOG if trends else fleet.CHECKS}
    if trends:
        fields.update(labels=history.LABELS, reasons=history.REASONS)
        template = template.replace("__HISTORY_JS__", (BASE / "lib" / "history.js").read_text(encoding="utf-8"))
    payload = json.dumps(fields, ensure_ascii=True,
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
    group.add_argument("--archive", type=Path, help="Save one validated cycle in this private directory")
    timeline = sub.add_parser("history", help="Compare archived cycles and produce a change report")
    timeline.add_argument("directory", type=Path)
    timeline.add_argument("--last", type=int, default=14, help="Number of latest cycles to read (2 to 90)")
    for cmd in (group, timeline):
        cmd.add_argument("--inventory", type=Path, required=True)
        cmd.add_argument("--keys", type=Path, help="Require HMAC on all snapshots using NODE.key files")
        cmd.add_argument("--max-hours", type=int, default=24)
    demo = sub.add_parser("demo", help="Create a standalone synthetic fleet report with no live checks")
    demo.add_argument("--history", action="store_true", help="Generate 14 synthetic cycles")
    for cmd in (timeline, demo):
        cmd.add_argument("--markdown", type=Path, help="New *.history.md operations brief")
    for cmd in (group, demo, timeline):
        cmd.add_argument("--html", type=Path, help="New offline .html report", required=cmd is demo)
        cmd.add_argument("--json-out", type=Path, help="New *.fleet.json or *.history.json summary")
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    if args.command == "collect":
        return collect(args)
    now = fleet.utc_now()
    is_history = args.command == "history" or (args.command == "demo" and args.history)
    if args.html:
        check_output(args.html, ".html")
    if args.json_out:
        check_output(args.json_out, ".history.json" if is_history else ".fleet.json")
    if is_history and args.markdown:
        check_output(args.markdown, ".history.md")
    if args.command == "demo":
        edge.require(args.history or not args.markdown, "Specify demo --history for Markdown output.")
        data = history.demo(now) if args.history else fleet.demo(now)
    else:
        expected = fleet.inventory(args.inventory)
        trust = "verified" if args.keys else "unsigned"
        if args.command == "history":
            cycles = history.load(args.directory, expected, args.keys, now, args.last)
            data = history.analyze(cycles, expected, now, args.max_hours, trust)
        else:
            reports = fleet.load_reports(args.directory, expected, args.keys, now)
            data = fleet.build(expected, reports, now, args.max_hours, trust)
            if args.archive:
                edge.require(not args.archive.is_symlink(), "Use a private archive directory.")
                edge.require(args.archive.resolve() != args.directory.resolve(),
                             "Keep the archive separate from incoming reports.")
                args.archive.mkdir(mode=0o700, exist_ok=True)
                cycle = history.pack(now, expected, reports, trust)
                write_report(args.archive / history.name(now), edge.serialized(cycle), history.SUFFIX)
                print(f"ARCHIVE  {history.name(now)}")
    if args.html:
        write_report(args.html, render(data), ".html")
    if args.json_out:
        write_report(args.json_out, edge.serialized(data), ".history.json" if is_history else ".fleet.json")
    if is_history:
        if args.markdown:
            write_report(args.markdown, history.markdown(data).encode("utf-8"), ".history.md")
        latest = data["cycles"][-1]
        print(f"HISTORY  {len(data['cycles'])} cycles | {data['trust']} | {latest['at']}")
        print("         " + "   ".join(f"{k}={n}" for k, n in latest["counts"].items()))
        return 0 if args.command == "demo" else data["exit_code"]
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

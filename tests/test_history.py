"""Regression tests for evidence gaps, historical gates and offline exports."""
import contextlib
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import audit
import edge
import fleet
import history

NOW = datetime(2026, 12, 10, 11, 0, tzinfo=timezone.utc)
NODE = "test-01"
CONFIG = fleet.read_json(ROOT / "examples/edge.json")
EXPECTED = {NODE: ("ubuntu", CONFIG)}


def snapshot(when, signal="ok", key=None, config=CONFIG, platform="ubuntu"):
    checks = dict.fromkeys(fleet.CHECKS, "ok")
    checks.update(ssh=signal, connector="skip", ingress="skip")
    return fleet.snapshot(NODE, platform, config, checks, when, key)


def compare(*signals):
    cycles = []
    for i, signal in enumerate(signals):
        at = NOW + timedelta(hours=i)
        if signal is None:
            reports = {}
        elif signal == "policy":
            cfg = dict(CONFIG, ssh=dict(CONFIG["ssh"], source="10.0.0.1/32"))
            reports = {NODE: snapshot(at, config=cfg)}
        elif signal == "platform":
            reports = {NODE: snapshot(at, platform="windows")}
        else:
            reports = {NODE: snapshot(at, signal)}
        cycles.append((at, reports))
    return history.analyze(cycles, EXPECTED, cycles[-1][0])


def kinds(cycle):
    return {f["check"]: f["kind"] for f in cycle["findings"]}


class ChangeDetection(unittest.TestCase):
    def test_end_to_end_classification(self):
        result = compare("ok", "drift", "drift", "ok", "ok", "drift")
        self.assertEqual([kinds(c).get("ssh") for c in result["cycles"]],
                         [None, "new", "ongoing", "resolved", None, "reopened"])
        latest = result["cycles"][-1]
        self.assertEqual(latest["findings"][0]["observations"], 1)
        self.assertEqual(latest["findings"][0]["first"], latest["at"])
        self.assertEqual(result["exit_code"], 2)

    def test_first_drift_has_no_assumed_pass(self):
        data = compare(None, "unknown", "drift")
        self.assertEqual(kinds(data["cycles"][-1]), {"ssh": "first"})

    def test_missing_never_closes_drift(self):
        data = compare("drift", None, None, "unknown", "drift", "ok")
        first, lost, _, unknown, returned, fixed = data["cycles"]
        self.assertEqual(kinds(lost), {"report": "gap", "ssh": "unverified"})
        self.assertEqual(kinds(unknown), {"ssh": "unverified"})
        self.assertEqual(kinds(returned), {"ssh": "ongoing"})
        self.assertEqual(kinds(fixed), {"ssh": "resolved"})
        finding = fixed["findings"][0]
        self.assertEqual(finding["first"], first["at"])
        self.assertEqual(finding["last"], returned["at"])
        self.assertEqual(finding["observations"], 2)
        self.assertEqual(data["exit_code"], 0)

    def test_wrong_baseline_or_platform_is_unverified(self):
        for reason in ("platform", "policy"):
            data = compare("drift", reason)
            latest = data["cycles"][-1]
            self.assertEqual(kinds(latest), {"ssh": "unverified", "report": "gap"})
            self.assertEqual(data["exit_code"], 2)
            self.assertEqual(latest["hosts"][NODE]["flags"], [reason])

    def test_expired_latest_and_historical_clocks(self):
        then = NOW - timedelta(days=3)
        cycles = [(then, {NODE: snapshot(then, "drift")}),
                  (then+timedelta(hours=12), {NODE: snapshot(then+timedelta(hours=12))})]
        data = history.analyze(cycles, EXPECTED, NOW)
        previous, latest = data["cycles"]
        self.assertEqual(previous["servers"]["drift"], 1)
        self.assertEqual(latest["servers"]["stale"], 1)
        self.assertEqual(kinds(latest)["ssh"], "unverified")
        self.assertEqual(data["exit_code"], 3)

    def test_repeated_and_older_results_do_not_resolve(self):
        for elapsed in (0, -1):
            cycles = [(NOW, {NODE: snapshot(NOW,"drift")}),
                      (NOW + timedelta(hours=1), {NODE: snapshot(NOW+timedelta(seconds=elapsed))})]
            data = history.analyze(cycles, EXPECTED, NOW+timedelta(hours=1))
            latest = data["cycles"][-1]
            self.assertEqual(latest["hosts"][NODE]["flags"], ["reused"])
            self.assertEqual(kinds(latest)["ssh"], "unverified")
            self.assertEqual(data["exit_code"], 3)

    def test_high_water_mark_survives_gap(self):
        cycles = [(NOW, {NODE: snapshot(NOW)}), (NOW+timedelta(hours=1), {}),
                  (NOW+timedelta(hours=2), {NODE: snapshot(NOW)})]
        data = history.analyze(cycles, EXPECTED, NOW+timedelta(hours=2))
        self.assertEqual(data["exit_code"], 3)
        self.assertEqual(data["cycles"][-1]["servers"]["unknown"], 1)

    def test_all_clear_includes_no_phantom_changes(self):
        data = compare("ok", "ok")
        self.assertEqual(data["exit_code"], 0)
        self.assertFalse(data["cycles"][1]["findings"])
        self.assertIn("No findings", history.markdown(data))

    def test_demo_ends_at_original_snapshot(self):
        data = history.demo(NOW)
        self.assertEqual(len(data["cycles"]), 14)
        latest = data["cycles"][-1]
        self.assertEqual(latest["servers"], fleet.demo(NOW)["counts"])
        self.assertEqual(latest["counts"], {"new":1, "first":0, "ongoing":1, "reopened":1,
                                            "open":3, "gap":2, "unverified":1, "resolved":2})
        self.assertIn("Synthetic demo", history.markdown(data))
        html = audit.render(data)
        self.assertNotIn(b"__HISTORY_JS__", html)
        self.assertNotIn(b"__EDGE_DATA__", html)
        self.assertNotIn(b'<script src=', html)
        self.assertIn(b"connect-src 'none'", html)

    def test_no_false_observations_when_entire_fleet_missing(self):
        data = compare(None, None)
        self.assertEqual(data["cycles"][-1]["counts"]["gap"], 1)
        self.assertEqual(data["exit_code"], 3)


class CycleFiles(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.keys = self.base / "keys"
        self.archive = self.base / "saved"
        self.incoming = self.base / "incoming"
        for directory in (self.keys, self.archive, self.incoming):
            directory.mkdir()
        (self.base / "edge.json").write_bytes(edge.serialized(CONFIG))
        self.inventory = self.base / "inventory.json"
        self.inventory.write_bytes(edge.serialized({NODE: {"config":"edge.json","platform":"ubuntu"}}))
        self.key = b"\x09"*32
        keyfile = self.keys / (NODE+".key")
        keyfile.write_text(self.key.hex())
        keyfile.chmod(0o600)
        self.end = NOW + timedelta(hours=1)
        self.paths = []

    def save(self, at, signal="ok"):
        reports = {NODE:snapshot(at, signal, self.key)}
        data = history.pack(at, EXPECTED, reports, "verified")
        path = self.archive / history.name(at)
        path.write_bytes(edge.serialized(data))
        self.paths.append(path)
        return path

    def load(self):
        return list(history.load(self.archive, EXPECTED, self.keys, self.end, 14))

    def test_order_and_bounds(self):
        self.save(self.end)
        self.save(NOW)
        self.assertEqual([when for when, _ in self.load()], [NOW, self.end])
        for count in (1, 91):
            with self.assertRaises(edge.PolicyError):
                list(history.load(self.archive, EXPECTED, self.keys, self.end, count))

    def test_forged_report_even_after_recomputing_checksum(self):
        self.save(NOW)
        path = self.save(self.end, "drift")
        data = fleet.read_json(path)
        data["reports"][NODE]["checks"]["ssh"] = "ok"
        del data["sha256"]
        data["sha256"] = history.checksum(data)
        path.write_bytes(edge.serialized(data))
        with self.assertRaisesRegex(edge.PolicyError, "signature mismatch"):
            self.load()

    def test_corruption_and_renaming(self):
        self.save(NOW)
        path = self.save(self.end)
        original = path.read_bytes()
        path.write_bytes(original.replace(b'"ok"', b'"drift"', 1))
        with self.assertRaisesRegex(edge.PolicyError, "checksum"):
            self.load()
        path.write_bytes(original)
        path.rename(path.with_name("20260101T000000Z.cycle.json"))
        with self.assertRaisesRegex(edge.PolicyError, "UTC"):
            self.load()

    def test_no_mixing_modes_or_inventories(self):
        self.save(NOW)
        self.save(self.end)
        with self.assertRaisesRegex(edge.PolicyError, "signature mode"):
            list(history.load(self.archive, EXPECTED, None, self.end, 14))
        with self.assertRaisesRegex(edge.PolicyError, "node IDs"):
            list(history.load(self.archive, dict(EXPECTED, other=EXPECTED[NODE]), self.keys, self.end, 14))

    def test_missing_files_or_future_archive(self):
        self.save(NOW)
        with self.assertRaisesRegex(edge.PolicyError, "at least two"):
            self.load()
        self.save(self.end + timedelta(hours=1))
        with self.assertRaisesRegex(edge.PolicyError, "UTC"):
            self.load()

    def test_archive_and_compare_cli_signed(self):
        args = ["--keys", str(self.keys), "--inventory", str(self.inventory)]
        for when, signal, code in [(NOW,"drift",2),(self.end,"ok",0)]:
            report = snapshot(when, signal, self.key)
            (self.incoming/"node.audit.json").write_bytes(edge.serialized(report))
            with patch.object(fleet, "utc_now", return_value=when), contextlib.redirect_stdout(StringIO()):
                result = audit.main(["fleet", str(self.incoming), *args, "--archive",str(self.archive)])
                self.assertEqual(result, code)
        path = self.base / "audit.history.json"
        html = self.base / "audit.history.html"
        md = self.base / "audit.history.md"
        with patch.object(fleet, "utc_now", return_value=self.end), contextlib.redirect_stdout(StringIO()):
            result = audit.main(["history", str(self.archive), *args,
                                 "--json-out",str(path),"--html",str(html),"--markdown",str(md)])
        self.assertEqual(result, 0)
        data = json.loads(path.read_text())
        self.assertEqual(data["cycles"][-1]["counts"]["resolved"], 1)
        self.assertIn("Resolved", md.read_text(encoding="utf-8"))
        for output in (path,html,md):
            body = output.read_text(encoding="utf-8")
            for secret in (self.key.hex(), report["hmac"], report["policy"], CONFIG["ssh"]["source"]):
                self.assertNotIn(secret, body)

    def test_output_conflicts_do_not_create_a_spurious_cycle(self):
        html = self.base / "existing.html"
        html.write_text("keep")
        with self.assertRaises(edge.PolicyError):
            audit.main(["fleet",str(self.incoming),"--inventory",str(self.inventory),
                        "--archive",str(self.archive),"--html",str(html)])
        self.assertFalse(list(self.archive.iterdir()))
        self.assertEqual(html.read_text(), "keep")

    def test_loading_only_latest_cycles(self):
        self.save(NOW)
        self.save(NOW + timedelta(minutes=30))
        self.save(self.end)
        cycles = list(history.load(self.archive, EXPECTED, self.keys, self.end, 2))
        self.assertEqual([t for t, _ in cycles], [NOW + timedelta(minutes=30), self.end])

    def test_command_line_demo(self):
        html = self.base / "timeline.html"
        proc = subprocess.run([sys.executable, "-IB", str(ROOT/"audit.py"), "demo", "--history",
                               "--html",str(html)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(html.is_file())
        self.assertIn("14 cycles",proc.stdout)

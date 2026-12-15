from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import audit
import edge
import fleet
import probes

NOW = datetime(2026, 12, 15, 10, 30, tzinfo=timezone.utc)
GATEWAY = json.loads((ROOT / "examples/gateway.json").read_text())
VALID = dict.fromkeys(fleet.CHECKS, "ok")
CIDR = GATEWAY["ssh"]["source"]
UFW = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip
To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    192.0.2.14  # ztna-edge-ssh
"""
SSH = """port 22
pubkeyauthentication yes
permitrootlogin no
authenticationmethods publickey
passwordauthentication no
kbdinteractiveauthentication no
disableforwarding yes
allowusers *@192.0.2.14/32
maxauthtries 3"""


class Probes(unittest.TestCase):
    def test_effective_ssh(self):
        self.assertEqual(probes.linux_ssh(SSH, CIDR), "ok")
        for wrong in (SSH.replace("permitrootlogin no", "permitrootlogin yes"),
                      SSH.replace(CIDR, "10.0.0.0/24"), SSH + "\nport 2222", SSH + "\nallowusers extra"):
            self.assertEqual(probes.linux_ssh(wrong, CIDR), "drift")
        self.assertEqual(probes.linux_ssh(None, CIDR), "unknown")

    def test_ufw_scope(self):
        self.assertEqual(probes.linux_firewall(UFW, CIDR), "ok")
        for wrong in (UFW.replace("deny", "allow"), UFW.replace("192.0.2.14", "Anywhere"),
                      UFW + "22/tcp (v6) ALLOW IN Anywhere (v6)", "Status: inactive",
                      UFW.replace("22/tcp", "80/tcp")):
            self.assertEqual(probes.linux_firewall(wrong, CIDR), "drift")
        self.assertEqual(probes.linux_firewall("", CIDR), "unknown")

    def test_windows_firewall(self):
        data = {"known": True, "baseline": True, "rule": True, "addresses": ["192.0.2.14"]}
        self.assertEqual(probes.windows_firewall(data, CIDR), "ok")
        for change in (dict(rule=False), dict(baseline=False), dict(addresses=[CIDR,CIDR]),
                       dict(addresses=["192.0.2.0/24"])):
            self.assertEqual(probes.windows_firewall(dict(data, **change), CIDR), "drift")
        self.assertEqual(probes.windows_firewall({"known": False}, CIDR), "unknown")

    def test_ports(self):
        for response in ("", '""', '"22/tcp"', '"127.0.0.1:8080->80/tcp, [::1]:3000->3000/tcp"'):
            self.assertEqual(probes.docker_ports(response), "ok")
        for address in ("0.0.0.0", "::", "[::]", "10.20.3.4"):
            self.assertEqual(probes.docker_ports(json.dumps(f"{address}:443->443/tcp")), "drift")
        self.assertEqual(probes.docker_ports(None), "unknown")
        self.assertEqual(probes.docker_ports('"unexpected format"'), "unknown")

    def test_exit_node_requires_both_defaults(self):
        ts = GATEWAY["tailscale"]
        routes = list(reversed(ts["routes"])) + ["0.0.0.0/0", "::/0"]
        self.assertEqual(probes.routes({"AdvertiseRoutes": routes}, ts), "ok")
        self.assertEqual(probes.routes({"AdvertiseRoutes": routes[:-1]}, ts), "drift")
        self.assertEqual(probes.routes({"AdvertiseRoutes": None}, dict(routes=[], exit_node=False)), "ok")
        self.assertEqual(probes.checked(probes.routes, {}, ts), "unknown")

    def test_cloudflare_is_opt_in_and_read_only(self):
        with patch.object(probes, "WIN", False), patch.object(probes, "run", return_value=None), \
                patch.object(edge, "api_client") as client:
            self.assertEqual(probes.collect(GATEWAY)["ingress"], "unknown")
            client.assert_not_called()
            cf = GATEWAY["cloudflare"]
            client.return_value.read.return_value = edge.merge({}, cf, {})
            self.assertEqual(probes.collect(GATEWAY, True)["ingress"], "ok")
            self.assertEqual([c[0] for c in client.return_value.method_calls], ["read"])
            client.return_value.read.return_value["ingress"][0]["originRequest"]["access"]["required"] = False
            self.assertEqual(probes.collect(GATEWAY, True)["ingress"], "drift")
            client.return_value.read.side_effect = edge.PolicyError("failed")
            self.assertEqual(probes.collect(GATEWAY, True)["ingress"], "unknown")

    def test_malformed_evidence_is_inconclusive(self):
        with patch.object(probes, "WIN", False), patch.object(probes, "run", return_value="sensitive output"):
            results = probes.collect(GATEWAY)
        self.assertNotIn("sensitive output", json.dumps(results))
        self.assertNotIn("ok", results.values())

    def test_linux_local_only(self):
        calls = []
        def respond(*args):
            calls.append(args)
            text = " ".join(map(str,args))
            if "sshd" in text:
                return SSH
            if "ufw" in text:
                return UFW
            if "systemctl" in text:
                return "active"
            if "docker" in text:
                self.assertIn("unix:///var/run/docker.sock", text)
                return '""'
            raise AssertionError(text)
        with patch.object(probes, "WIN", False), patch.object(probes, "run", side_effect=respond):
            result = probes.collect(dict(GATEWAY, cloudflare=None, tailscale=None))
        self.assertEqual(result, dict(VALID, mesh="skip", routes="skip", connector="skip", ingress="skip"))
        self.assertEqual(len(calls), 4)

    def test_windows_collector(self):
        def respond(*args):
            text = " ".join(map(str,args))
            if "powershell.exe" in text:
                return json.dumps({"services": {"docker": True, "Cloudflared": False},
                                   "firewall": {"known": True, "baseline": True, "rule": True,
                                                "addresses": [CIDR]}})
            if "docker.exe" in text:
                self.assertIn("npipe:////./pipe/docker_engine", text)
                return '""'
            if "status" in text:
                return '{"BackendState":"Running"}'
            if "prefs" in text:
                return '{"AdvertiseRoutes":null}'
            raise AssertionError(text)
        with patch.object(probes, "WIN", True), patch.object(probes, "run", side_effect=respond), \
                patch.object(probes, "windows_ssh", return_value="ok"):
            self.assertEqual(probes.collect(GATEWAY), dict(VALID, connector="drift", routes="drift",
                                                         ingress="unknown"))

    def test_command_timeout(self):
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 1)) as runner:
            self.assertIsNone(probes.run("dummy"))
            self.assertFalse(runner.call_args.kwargs["shell"])
            self.assertNotIn("DOCKER_HOST", runner.call_args.kwargs["env"])


class Evidence(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.path = self.folder / "current.audit.json"
        self.snapshot = fleet.snapshot("branch-01", "ubuntu", GATEWAY, VALID.copy(), NOW)
        self.expected = {"branch-01": ("ubuntu", GATEWAY)}

    def load(self, data, keys=None):
        self.path.write_bytes(edge.serialized(data))
        return fleet.load_reports(self.folder, self.expected, keys, NOW)

    def test_hmac_is_required_when_keys_configured(self):
        path = self.folder / "branch-01.key"
        path.write_text("09"*32)
        path.chmod(0o600)
        signed = fleet.snapshot("branch-01", "ubuntu", GATEWAY, VALID.copy(), NOW, fleet.key_bytes(path))
        self.assertEqual(self.load(signed, self.folder)["branch-01"], signed)
        with self.assertRaises(edge.PolicyError):
            self.load(signed)
        with self.assertRaises(edge.PolicyError):
            self.load(self.snapshot, self.folder)
        signed["checks"]["ports"] = "drift"
        with self.assertRaises(edge.PolicyError):
            self.load(signed, self.folder)

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_world_readable_key_is_rejected(self):
        path = self.folder / "key"
        path.write_text("08"*32)
        path.chmod(0o644)
        with self.assertRaises(edge.PolicyError):
            fleet.key_bytes(path)

    def test_invalid_schema_or_values(self):
        for change in [dict(schema="2"), dict(extra="bad"), dict(hmac="000"), dict(time="yesterday"),
                       dict(platform="other"), dict(node="../outside"), dict(node="con"),
                       dict(checks=dict(VALID, ports="skip")), dict(checks={"ssh":"ok"}),
                       dict(checks=dict(VALID, ssh="<script>"))]:
            with self.subTest(change=change), self.assertRaises(edge.PolicyError):
                self.load(dict(self.snapshot, **change))

    def test_duplicate_unknown_and_future(self):
        with self.assertRaises(edge.PolicyError):
            self.load(dict(self.snapshot, node="unknown"))
        with self.assertRaises(edge.PolicyError):
            self.load(dict(self.snapshot, time=fleet.stamp(NOW + timedelta(minutes=6))))
        self.load(self.snapshot)
        (self.folder / "another.audit.json").write_bytes(self.path.read_bytes())
        with self.assertRaises(edge.PolicyError):
            self.load(self.snapshot)

    def test_missing_and_unknown_are_never_green(self):
        missing = fleet.build(self.expected, {}, NOW)
        self.assertEqual(missing["counts"]["missing"], 1)
        self.assertEqual(missing["exit_code"], 3)
        self.snapshot["checks"]["ingress"] = "unknown"
        self.assertEqual(fleet.build(self.expected, self.load(self.snapshot), NOW)["exit_code"], 3)

    def test_unmanaged_skip_must_match_approved_policy(self):
        self.snapshot["checks"]["ingress"] = "skip"
        with self.assertRaises(edge.PolicyError):
            fleet.build(self.expected, self.load(self.snapshot), NOW)

    def test_age_boundary(self):
        reports = self.load(self.snapshot)
        self.assertEqual(fleet.build(self.expected, reports, NOW + timedelta(hours=24))["exit_code"], 0)
        data = fleet.build(self.expected, reports, NOW + timedelta(hours=24,seconds=1))
        self.assertEqual((data["exit_code"], data["nodes"][0]["status"]), (3, "stale"))

    def test_policy_platform_and_stale_drift(self):
        self.snapshot["platform"] = "windows"
        self.snapshot["policy"] = "f"*64
        data = fleet.build(self.expected, self.load(self.snapshot), NOW + timedelta(days=3))
        self.assertEqual(data["exit_code"], 2)
        self.assertEqual(data["nodes"][0]["flags"], ["platform", "policy", "stale"])

    def test_inventory_paths_and_example(self):
        self.assertEqual(len(fleet.inventory(ROOT / "examples/fleet/inventory.json")), 2)
        path = self.folder / "inventory.json"
        path.write_text('{"node":{"platform":"ubuntu","config":"../evil.json"}}')
        with self.assertRaisesRegex(edge.PolicyError, "under the inventory"):
            fleet.inventory(path)

    def test_safe_output(self):
        audit.write_report(self.path, b"existing", ".audit.json")
        with self.assertRaises(edge.PolicyError):
            audit.write_report(self.path, b"replacement", ".audit.json")
        self.assertEqual(self.path.read_bytes(), b"existing")

    def test_no_raw_secrets_in_evidence(self):
        data = fleet.build(self.expected, self.load(self.snapshot), NOW)
        for output in (json.dumps(self.snapshot), audit.render(data).decode()):
            for value in (GATEWAY["cloudflare"]["account_id"], GATEWAY["cloudflare"]["tunnel_id"],
                          GATEWAY["cloudflare"]["ingress"][0]["aud"], CIDR, "grafana.example.com"):
                self.assertNotIn(value, output)

    def test_demo_and_html_encoding(self):
        data = fleet.demo(NOW)
        self.assertEqual(data["counts"], dict(ok=7, drift=2, unknown=1, missing=1, stale=1))
        data["nodes"][0]["node"] = "</script><img src=x>"
        html = audit.render(data)
        self.assertNotIn(b"</script><img", html)
        self.assertNotIn(b"__EDGE_DATA__", html)
        self.assertIn(b"connect-src 'none'", html)

    def test_cli_fleet(self):
        inventory = ROOT / "examples/fleet/inventory.json"
        for name, check in [("branch-01", VALID.copy()),
                            ("branch-02", dict(VALID, connector="skip", ingress="skip"))]:
            platform, cfg = fleet.inventory(inventory)[name]
            snap = fleet.snapshot(name, platform, cfg, check, fleet.utc_now())
            (self.folder / f"{name}.audit.json").write_bytes(edge.serialized(snap))
        args = [sys.executable, "-IB", str(ROOT / "audit.py"), "fleet", str(self.folder),
                "--inventory", str(inventory)]
        result = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.folder / "branch-02.audit.json").unlink()
        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 3)
        self.snapshot["time"] = fleet.stamp(fleet.utc_now())
        self.snapshot["checks"]["ssh"] = "drift"
        (self.folder / "branch-01.audit.json").write_bytes(edge.serialized(self.snapshot))
        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 2)
        self.path.write_bytes(b"{}")
        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 1)

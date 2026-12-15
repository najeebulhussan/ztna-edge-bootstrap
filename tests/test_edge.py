import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import edge


def gateway():
    return json.loads((ROOT / "examples/gateway.json").read_text())


class Validation(unittest.TestCase):
    def setUp(self):
        self.cfg = gateway()

    def test_all_examples_plan_without_secrets(self):
        for example in (ROOT / "examples").glob("*.json"):
            result = subprocess.run([sys.executable, "-I", str(ROOT / "lib/edge.py"),
                                     "plan", str(example)], capture_output=True, text=True, check=True)
            self.assertIn("Offline preview", result.stdout)
            self.assertNotIn("bbbbbbbb", result.stdout)
            self.assertFalse(result.stderr)

    def test_no_real_apply_with_examples(self):
        with self.assertRaises(edge.PolicyError):
            edge.validate(self.cfg, live=True)

    def test_ssh_lockout_guard(self):
        self.cfg["ssh"]["source"] = "10.23.0.0/24"
        self.cfg["cloudflare"] = None
        edge.validate(self.cfg, True, "10.23.0.9")
        for peer in ("10.23.1.1", "2001:db8::1", "invalid"):
            with self.subTest(peer=peer), self.assertRaises(edge.PolicyError):
                edge.validate(self.cfg, True, peer)

    def test_invalid_ssh_scope(self):
        for value in ["0.0.0.0/0", "10.0.0.0/8", "127.0.0.1/32", "::/0",
                      "169.254.0.1/32", "10.23.0.1/24", "224.0.0.1/32", None]:
            self.cfg["ssh"]["source"] = value
            with self.subTest(value=value), self.assertRaises(edge.PolicyError):
                edge.validate(self.cfg)

    def test_invalid_routes(self):
        for routes in [["0.0.0.0/0"], ["8.8.8.0/24"], ["192.168.1.1/24"],
                       ["10.0.0.0/8","10.0.0.0/9"], ["10.0.0.0/8"] * 2, ["::/0"], ""]:
            self.cfg["tailscale"]["routes"] = routes
            with self.subTest(routes=routes), self.assertRaises(edge.PolicyError):
                edge.validate(self.cfg)

    def test_unmanaged_vs_withdraw(self):
        self.cfg["tailscale"] = None
        self.assertFalse(edge.settings(edge.validate(self.cfg))["mesh"])
        self.cfg["tailscale"] = {"routes": [], "exit_node": False}
        settings = edge.settings(edge.validate(self.cfg))
        self.assertTrue(settings["mesh"])
        self.assertEqual(settings["routes"], "")
        self.assertFalse(settings["exit"])

    def test_invalid_type(self):
        self.cfg["tailscale"]["exit_node"] = "false"
        with self.assertRaises(edge.PolicyError):
            edge.validate(self.cfg)

    def test_unknown_fields_and_secrets(self):
        self.cfg["cloudflare"]["api_token"] = "private-value"
        with self.assertRaises(edge.PolicyError) as err:
            edge.validate(self.cfg)
        self.assertNotIn("private-value", str(err.exception))

    def test_duplicate_keys(self):
        with self.assertRaises(edge.PolicyError):
            json.loads('{"exit_node":false,"exit_node":true}', object_pairs_hook=edge.no_duplicates)

    def test_invalid_hostname_and_origin(self):
        for field, value in [("hostname", "*.example.com"), ("hostname", "a.\nexample.com"),
                             ("aud", ""), ("service", "http://127.0.0.1:65536"),
                             ("service", "http://169.254.169.254:80"),
                             ("service", "http://127.0.0.1:8080@other.org"),
                             ("service", "ssh://127.0.0.1:22")]:
            cfg = gateway()
            cfg["cloudflare"]["ingress"][0][field] = value
            with self.subTest(value=value), self.assertRaises(edge.PolicyError):
                edge.validate(cfg)

    def test_duplicate_host(self):
        self.cfg["cloudflare"]["ingress"] *= 2
        with self.assertRaises(edge.PolicyError):
            edge.validate(self.cfg)


class FakeApi:
    def __init__(self):
        self.original = {"ingress": [{"hostname": "other.example.com", "service": "http://localhost:81",
                                      "originRequest": {"connectTimeout": 10}},
                                     {"service": "http_status:404", "originRequest": {}}],
                         "warp-routing": {"enabled": False}, "futureField": ["keep"]}
        self.remote = copy.deepcopy(self.original)
        self.puts = 0
        self.reads = 0
        self.token = "mockconnectorvalue0123456789"
        self.token_reads = 0

    def read(self):
        self.reads += 1
        return copy.deepcopy(self.remote)

    def request(self, endpoint, payload=None):
        if endpoint == "token":
            self.token_reads += 1
            return self.token
        assert endpoint == "configurations" and set(payload) == {"config"}
        self.remote = copy.deepcopy(payload["config"])
        self.puts += 1


class Reconcile(unittest.TestCase):
    def setUp(self):
        self.cfg = gateway()["cloudflare"]
        self.api = FakeApi()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.staged = self.state / "tunnel.next"
        self.active = self.state / "tunnel.token"
        self.backup = self.state / "previous-config.json"

    def sync(self, preview=False):
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            edge.sync(self.cfg, self.api, self.state, preview)
        self.assertNotIn(self.api.token, logs.getvalue())

    def test_read_only(self):
        self.sync(True)
        self.assertEqual((self.api.puts, self.api.token_reads), (0, 0))
        self.assertFalse(list(self.state.iterdir()))

    def test_second_run_no_writes(self):
        self.sync()
        self.assertEqual(self.staged.read_text(), self.api.token)
        if os.name != "nt":
            self.assertEqual(self.staged.stat().st_mode & 0o777, 0o600)
        self.staged.replace(self.active)
        before = {p: p.stat().st_mtime_ns for p in self.state.iterdir()}
        self.sync()
        self.assertEqual(self.api.puts, 1)
        self.assertEqual(before, {p: p.stat().st_mtime_ns for p in self.state.iterdir()})
        self.assertEqual(json.loads(self.backup.read_text()), {"config": self.api.original})
        remote = self.api.remote
        self.assertEqual(remote["ingress"][0], self.api.original["ingress"][0])
        self.assertEqual(remote["ingress"][-1], self.api.original["ingress"][-1])
        self.assertEqual(remote["futureField"], ["keep"])
        self.assertEqual(remote["warp-routing"], {"enabled": False})
        access = remote["ingress"][1]["originRequest"]["access"]
        self.assertEqual(access, {"required": True, "teamName": "example", "audTag": ["b"*64]})

    def test_empty_config(self):
        self.api.remote = {}
        self.sync()
        self.assertEqual(self.api.remote["ingress"][-1], edge.DENY)

    def test_rotate_token_without_put(self):
        self.sync()
        self.staged.replace(self.active)
        self.api.token += "rotate"
        self.sync()
        self.assertEqual(self.api.puts, 1)
        self.assertEqual(self.staged.read_text(), self.api.token)
        self.assertNotEqual(self.active.read_bytes(), self.staged.read_bytes())

    def test_managed_update_preserves_other_fields(self):
        self.sync()
        self.api.remote["ingress"][1]["originRequest"]["http2Origin"] = True
        self.cfg["ingress"][0]["service"] = "http://127.0.0.1:9999"
        self.sync()
        self.sync()
        self.assertEqual(self.api.puts, 2)
        row = self.api.remote["ingress"][1]
        self.assertTrue(row["originRequest"]["http2Origin"])
        self.assertEqual(row["service"], self.cfg["ingress"][0]["service"])

    def test_remote_drift(self):
        self.sync()
        self.api.remote["ingress"][1]["originRequest"]["access"]["required"] = False
        with self.assertRaises(edge.PolicyError):
            self.sync()
        self.assertEqual(self.api.puts, 1)

    def test_refuse_shadowing_and_takeover(self):
        for row in [{"hostname": "*.example.com", "service": "http_status:404"}, {"path": "^/private"},
                    {"hostname": "grafana.example.com", "service": "http://localhost:99"}, {"service": "http://127.0.0.1:9000"}]:
            self.api.remote["ingress"] = [row]
            with self.subTest(row=row), self.assertRaises(edge.PolicyError):
                self.sync()
        self.assertFalse(self.api.puts)

    def test_concurrent_writer(self):
        with patch.object(self.api, "read", side_effect=[{}, self.api.remote]):
            with self.assertRaises(edge.PolicyError):
                self.sync()
        self.assertFalse(self.api.puts)
        self.assertFalse(self.staged.exists())

    def test_readback_did_not_change(self):
        with patch.object(self.api, "read", return_value={}):
            with self.assertRaises(edge.PolicyError):
                self.sync()
        self.assertFalse(self.staged.exists())
        self.assertTrue(self.backup.exists())

    def test_multiple_hosts_and_no_implicit_deletion(self):
        first = self.cfg["ingress"][0]
        self.cfg["ingress"].append(dict(first, hostname="second.example.com", aud="c"*64))
        self.sync()
        self.cfg["ingress"].pop(0)
        self.sync()
        self.assertEqual(self.api.puts, 1)
        self.assertEqual([row.get("hostname") for row in self.api.remote["ingress"]],
                         ["other.example.com", "grafana.example.com", "second.example.com", None])

    def test_api_defaults_preserve_order_and_types(self):
        self.assertTrue(edge.includes({"ingress": [dict(edge.DENY, originRequest={})]},
                                      {"ingress": [edge.DENY]}))
        self.assertFalse(edge.includes([1, 2], [2, 1]))
        self.assertFalse(edge.includes({"required": 1}, {"required": True}))

    def test_unrelated_host_loss_detected(self):
        wanted = edge.merge(self.api.remote, self.cfg, {})
        wanted["ingress"].pop(0)
        with patch.object(self.api, "read", side_effect=[self.api.remote, self.api.remote, wanted]):
            with self.assertRaises(edge.PolicyError):
                self.sync()
        self.assertFalse(self.staged.exists())

    def test_invalid_token_fails_before_put(self):
        self.api.token = "bad"
        with self.assertRaises(edge.PolicyError):
            self.sync()
        self.assertFalse(self.api.puts)


class Transport(unittest.TestCase):
    def setUp(self):
        self.api = edge.Cloudflare(gateway()["cloudflare"], "test-placeholder-0001")

    def test_api_envelope_and_url(self):
        with patch.object(self.api.client, "open", return_value=io.BytesIO(b'{"success":false,"errors":["sensitive"]}')) as mock:
            with self.assertRaises(edge.PolicyError) as error:
                self.api.read()
            self.assertNotIn("sensitive", str(error.exception))
            req = mock.call_args.args[0]
            self.assertTrue(req.full_url.startswith("https://api.cloudflare.com/client/v4/accounts/"))
            self.assertEqual(req.get_method(), "GET")
            self.assertTrue(req.full_url.endswith("/configurations"))

    def test_no_redirect(self):
        with self.assertRaises(edge.PolicyError):
            edge.NoRedirect().redirect_request(None, None, 307, "", {}, "https://elsewhere.invalid")

    def test_no_write_retry(self):
        with patch.object(self.api.client, "open", side_effect=TimeoutError) as mock:
            with self.assertRaises(edge.PolicyError):
                self.api.request("configurations", {"config": {}})
            self.assertEqual(mock.call_count, 1)
            self.assertEqual(mock.call_args.args[0].get_method(), "PUT")

    def test_transient_read_retry(self):
        busy = urllib.error.HTTPError("https://example.org", 429, "busy", {}, None)
        response = io.BytesIO(b'{"success":true,"result":{"config":{}}}')
        with patch("time.sleep"), patch.object(self.api.client, "open", side_effect=[busy, response]) as mock:
            self.assertEqual(self.api.read(), {})
            self.assertEqual(mock.call_count, 2)


if __name__ == "__main__":
    unittest.main()

"""Shared policy validation and Cloudflare synchronization. Python 3.10+, stdlib only."""
import argparse
import copy
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
EXAMPLES = tuple(map(ipaddress.ip_network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DENY = {"service": "http_status:404"}


class PolicyError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PolicyError(message)


def no_duplicates(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON property.")
    return obj


def fields(obj, names, section):
    require(isinstance(obj, dict) and set(obj) == set(names.split()),
            f"Expected exactly these fields in {section}: {names}")


def matches(value, pattern, name):
    require(isinstance(value, str) and re.fullmatch(pattern, value), f"Invalid {name}.")


def network(value):
    try:
        if isinstance(value, str) and "/" in value:
            net = ipaddress.IPv4Network(value)
            if str(net) == value:
                return net
    except ValueError:
        pass
    raise PolicyError("Use canonical IPv4 CIDR notation with no host bits set.")


def validate(config, live=False, peer=None):
    fields(config, "ssh tailscale cloudflare", "config")
    ssh = config["ssh"]
    fields(ssh, "ubuntu_user source", "ssh")
    matches(ssh["ubuntu_user"], r"[a-z_][a-z0-9_-]{0,30}", "Ubuntu user")
    require(ssh["ubuntu_user"] != "root", "Use a non-root SSH account.")
    src = network(ssh["source"])
    require(src.prefixlen >= 24 and not (src.is_loopback or src.is_multicast or
            src.is_link_local or src.network_address.is_unspecified or src.is_reserved),
            "SSH requires a management IPv4 /24 to /32.")
    if live:
        require(not any(src.overlaps(x) for x in EXAMPLES), "Replace the example SSH source.")
        if peer:
            try:
                require(ipaddress.ip_address(peer) in src, "SSH client is outside the management CIDR.")
            except ValueError as exc:
                raise PolicyError("Invalid SSH peer address.") from exc
    ts = config["tailscale"]
    if ts is not None:
        fields(ts, "routes exit_node", "tailscale")
        require(type(ts["exit_node"]) is bool, "exit_node must be true or false.")
        require(isinstance(ts["routes"], list) and len(ts["routes"]) <= 32,
                "routes must be an array with up to 32 entries.")
        nets = []
        for route in ts["routes"]:
            net = network(route)
            require(any(net.subnet_of(p) for p in PRIVATE), "Advertise only RFC 1918 subnets.")
            require(not any(net.overlaps(p) for p in nets), "Overlapping routes.")
            nets.append(net)
    cf = config["cloudflare"]
    if cf is not None:
        fields(cf, "account_id tunnel_id team ingress", "cloudflare")
        matches(cf["account_id"], r"[0-9a-f]{32}", "account ID")
        matches(cf["tunnel_id"], r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", "tunnel ID")
        matches(cf["team"], LABEL, "Access team slug")
        require(isinstance(cf["ingress"], list) and 1 <= len(cf["ingress"]) <= 100,
                "Supply 1 to 100 ingress rules.")
        hosts = set()
        for item in cf["ingress"]:
            fields(item, "hostname service aud", "ingress")
            host = item["hostname"]
            matches(host, rf"(?:{LABEL}\.)+[a-z]{{2,63}}", "lowercase DNS name")
            require(len(host) <= 253 and host not in hosts, "Duplicate or long hostname.")
            hosts.add(host)
            matches(item["aud"], r"[0-9a-f]{64}", "Access application AUD")
            matches(item["service"], r"https?://127\.0\.0\.1:[1-9][0-9]{0,4}", "loopback HTTP origin")
            require(int(item["service"].rsplit(":", 1)[1]) <= 65535, "Invalid service port.")
            if live:
                require(not re.search(r"(^|\.)example\.(org|com|net)$", host) and
                        cf["account_id"] != "a" * 32 and item["aud"] != "b" * 64 and
                        cf["tunnel_id"] != "12345678-1234-4234-8234-123456789abc",
                        "Replace example Cloudflare values.")
    return config


def settings(config):
    src = network(config["ssh"]["source"])
    ts = config["tailscale"]
    return {
        "user": config["ssh"]["ubuntu_user"],
        "source": str(src),
        "mesh": ts is not None,
        "routes": ",".join(ts["routes"]) if ts else "",
        "exit": bool(ts and ts["exit_node"]),
        "tunnel": config["cloudflare"] is not None,
    }


def plan(config):
    s = settings(config)
    print("PLAN   Offline preview | no host or API changes")
    print("HOST   Docker Engine + OpenSSH | public keys only | forwarding disabled in SSH")
    print(f"RULE   Allow TCP/22 from {s['source']} | default block inbound")
    if s["mesh"]:
        print(f"MESH   tailscale set --advertise-routes={s['routes']} "
              f"--advertise-exit-node={str(s['exit']).lower()}")
    else:
        print("MESH   Unmanaged")
    if s["tunnel"]:
        for rule in config["cloudflare"]["ingress"]:
            print(f"ROUTE  {rule['hostname']} -> {rule['service']} | Access JWT required")
        print("OTHER  http_status:404 | preserve unrelated rules | DNS unchanged")
    else:
        print("TUNNEL Unmanaged")


def desired_rules(cf):
    return [{"hostname": i["hostname"], "service": i["service"],
             "originRequest": {"access": {"required": True, "teamName": cf["team"],
                                          "audTag": [i["aud"]]}}}
            for i in cf["ingress"]]


def merge(current, cf, owned):
    """Preserve all unrelated fields and order. Never silently claim a hostname."""
    require(isinstance(current, dict), "Unexpected tunnel configuration.")
    require(isinstance(owned, dict), "Invalid tunnel ownership ledger.")
    out = copy.deepcopy(current)
    rules = out.setdefault("ingress", [])
    require(isinstance(rules, list) and all(isinstance(r, dict) for r in rules),
            "Invalid remote ingress.")
    if rules and not rules[-1].get("hostname") and not rules[-1].get("path"):
        require(rules[-1].get("service") == DENY["service"], "Refusing a non-404 catch-all.")
    else:
        rules.append(DENY.copy())
    seen = {}
    for rule in rules[:-1]:
        name = rule.get("hostname")
        require(isinstance(name, str) and name and "*" not in name and
                isinstance(rule.get("service"), str) and rule["service"],
                "Review wildcard or unscoped ingress before syncing.")
        seen.setdefault(name.lower().rstrip("."), []).append(rule)
    for want in desired_rules(cf):
        name = want["hostname"]
        hits = seen.get(name, [])
        if not hits:
            rules.insert(-1, want)
            continue
        require(len(hits) == 1 and not hits[0].get("path"), f"Ambiguous ingress for {name}.")
        old = hits[0]
        origin = old.get("originRequest") or {}
        require(isinstance(origin, dict), "Unexpected origin settings.")
        access = origin.get("access")
        require(isinstance(access, dict), f"Unmanaged hostname conflict for {name}.")
        actual = {"hostname": old["hostname"], "service": old.get("service"),
                  "originRequest": {"access": {k: access.get(k) for k in ("required", "teamName", "audTag")}}}
        require(isinstance(access.get("required"), bool) and
                (actual == want or actual == owned.get(name)), f"Unmanaged hostname or drift for {name}.")
        old["service"] = want["service"]
        access.update(want["originRequest"]["access"])
    return out


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise PolicyError("Unexpected API redirect.")


class Cloudflare:
    def __init__(self, cf, token):
        self.base = ("https://api.cloudflare.com/client/v4/accounts/"
                     f"{cf['account_id']}/cfd_tunnel/{cf['tunnel_id']}")
        matches(token, r"[A-Za-z0-9_-]{16,512}", "Cloudflare API token")
        self.headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        self.client = urllib.request.build_opener(NoRedirect())

    def request(self, endpoint, payload=None):
        data = json.dumps(payload, allow_nan=False).encode() if payload is not None else None
        req = urllib.request.Request(self.base + "/" + endpoint, data=data,
                                     headers=self.headers, method="PUT" if data else "GET")
        # Never replay a write after an uncertain response.
        for attempt in range(3):
            try:
                with self.client.open(req, timeout=20) as resp:
                    result = json.load(resp, object_pairs_hook=no_duplicates)
                require(isinstance(result, dict) and result.get("success") is True and
                        "result" in result, "Cloudflare rejected the request.")
                return result["result"]
            except urllib.error.HTTPError as exc:
                if data or attempt == 2 or exc.code not in (429, 500, 502, 503, 504):
                    raise PolicyError(f"Cloudflare {endpoint} returned HTTP {exc.code}.") from None
            except OSError:
                if data or attempt == 2:
                    raise PolicyError("Cloudflare network error. Check remote state before retry.") from None
            time.sleep(2 ** attempt)

    def read(self):
        result = self.request("configurations")
        require(isinstance(result, dict) and isinstance(result.get("config"), dict),
                "Expected a configured, remotely managed tunnel.")
        return result["config"]


def store(path, data):
    """Atomic private writes inside the provisioner's restricted directory."""
    if path.exists() and path.read_bytes() == data:
        if os.name != "nt":
            path.chmod(0o600)
        return False
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    return True


def serialized(data):
    return (json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def includes(actual, expected):
    """Allow server-added defaults. Require the original keys, rule order and values."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and includes(actual[key], value) for key, value in expected.items())
    if isinstance(expected, list):
        return (isinstance(actual, list) and len(actual) == len(expected)
                and all(includes(a, b) for a, b in zip(actual, expected)))
    return type(actual) is type(expected) and actual == expected


def sync(cf, api, state, preview=False):
    ledger = state / (cf["tunnel_id"] + ".json")
    owned = json.loads(ledger.read_bytes()) if ledger.exists() else {}
    current = api.read()
    target = merge(current, cf, owned)
    changed = target != current
    if preview:
        for item in cf["ingress"]:
            name = item["hostname"]
            existing = next((row for row in current.get("ingress", []) if row.get("hostname") == name), None)
            updated = next(row for row in target["ingress"] if row.get("hostname") == name)
            action = "add" if existing is None else ("keep" if existing == updated else "update")
            print(f"REMOTE {action:6} {name} -> {item['service']}")
        print("REMOTE Ingress update needed" if changed else "REMOTE Ingress already matches")
        return
    token = api.request("token")
    matches(token, r"[A-Za-z0-9+/=_-]{20,8192}", "connector token")
    if changed:
        require(api.read() == current, "Tunnel changed during sync. Retry after review.")
        store(state / "previous-config.json", serialized({"config": current}))
        api.request("configurations", {"config": target})
        observed = api.read()
        require(includes(observed, target) and merge(observed, cf, {}) == observed,
                "Tunnel read-back failed. Review previous-config.json.")
    store(ledger, serialized({r["hostname"]: r for r in desired_rules(cf)}))
    # The service manager promotes the staged token after configuration succeeds.
    live = state / "tunnel.token"
    staged = state / "tunnel.next"
    if not live.exists() or live.read_bytes() != token.encode():
        store(staged, token.encode())
    else:
        staged.unlink(missing_ok=True)
    print("REMOTE Ingress updated" if changed else "REMOTE Ingress already matches")


def api_client(cf, state):
    secret = state / "cf-api.token"
    if os.name != "nt":
        for path in (state, secret):
            require(not path.is_symlink() and path.stat().st_uid == os.geteuid() and
                    not stat.S_IMODE(path.stat().st_mode) & 0o077, "Unsafe state/token permissions.")
    return Cloudflare(cf, secret.read_text(encoding="ascii").strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["plan", "settings", "check", "sync"])
    parser.add_argument("config", type=Path)
    parser.add_argument("--peer")
    parser.add_argument("--state", type=Path)
    args = parser.parse_args()
    config = validate(json.loads(args.config.read_text(encoding="utf-8-sig"),
                                 object_pairs_hook=no_duplicates),
                      live=args.action != "plan", peer=args.peer)
    if args.action == "plan":
        plan(config)
    elif args.action == "settings":
        print(json.dumps(settings(config)))
    else:
        state = args.state
        cf = config["cloudflare"]
        require(state and state.is_dir() and cf, "Configure a tunnel and private state directory.")
        api = api_client(cf, state)
        sync(cf, api, state, preview=args.action == "check")


if __name__ == "__main__":
    try:
        main()
    except PolicyError as exc:
        sys.exit(f"ERROR  {exc}")
    except (OSError, ValueError, TypeError, RecursionError):
        sys.exit("ERROR  Invalid data or file access. Check paths, permissions and JSON.")

"""Local-only probes. Never copy raw command output or configuration into a report."""
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess

import edge

HERE = Path(__file__).resolve().parent
WIN = os.name == "nt"
PROGRAMS = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
WINDOWS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
STATE = PROGRAMS / "ZTNA-Edge" if WIN else Path("/etc/ztna-edge")
PLATFORM = "windows" if WIN else "ubuntu"
OK, DRIFT, UNKNOWN, SKIP = "ok", "drift", "unknown", "skip"


def run(*args):
    """Return successful stdout only. No shell, password prompts or remote Docker contexts."""
    env = {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent"}
    if WIN:
        for name in ("SystemRoot", "SystemDrive", "WINDIR", "ProgramFiles", "ProgramData",
                     "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA"):
            if name in os.environ:
                env[name] = os.environ[name]
        env["PATH"] = f"{WINDOWS};{WINDOWS.parent};{WINDOWS / 'WindowsPowerShell' / 'v1.0'}"
        env["PSModulePath"] = str(WINDOWS / "WindowsPowerShell" / "v1.0" / "Modules")
    try:
        proc = subprocess.run([str(a) for a in args], shell=False, timeout=25, env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if proc.returncode == 0:
            return proc.stdout.decode("utf-8-sig").strip()
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        pass
    return None


def outcome(test):
    return OK if test else DRIFT


def checked(fn, *args):
    try:
        return fn(*args)
    except (ValueError, KeyError, AttributeError, TypeError, OSError, IndexError, RecursionError):
        return UNKNOWN


def linux_ssh(text, cidr):
    if not text:
        return UNKNOWN
    values = {}
    for line in text.splitlines():
        k, _, val = line.partition(" ")
        values.setdefault(k, []).append(val.strip())
    expected = {"port": "22", "permitrootlogin": "no", "authenticationmethods": "publickey",
                "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
                "pubkeyauthentication": "yes", "disableforwarding": "yes",
                "allowusers": "*@" + cidr, "maxauthtries": "3"}
    if "port" not in values:
        return UNKNOWN
    return outcome(all(values.get(k) == [v] for k, v in expected.items()))


def linux_firewall(text, cidr):
    if not text:
        return UNKNOWN
    if "Status: inactive" in text:
        return DRIFT
    if "Status: active" not in text or "Default:" not in text:
        return UNKNOWN
    if not re.search(r"Default:\s+deny \(incoming\)", text):
        return DRIFT
    rules = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if re.search(r"\b(ALLOW|LIMIT|DENY|REJECT)\b", line) and " OUT " not in line:
            rules.append(line)
    if len(rules) != 1:
        return DRIFT
    match = re.fullmatch(r"22/tcp\s+ALLOW IN\s+([0-9./]+)", rules[0])
    return outcome(bool(match) and ipaddress.ip_network(match[1]) == ipaddress.ip_network(cidr))


def windows_firewall(data, cidr):
    if not data or data.get("known") is not True:
        return UNKNOWN
    if data.get("baseline") is not True or data.get("rule") is not True:
        return DRIFT
    addresses = data["addresses"]
    if addresses == ["Any"]:
        return DRIFT
    return outcome(isinstance(addresses, list) and len(addresses) == 1 and
                   ipaddress.ip_network(addresses[0]) == ipaddress.ip_network(cidr))


def windows_ssh():
    path = Path(os.environ["ProgramData"]) / "ssh" / "sshd_config"
    if not path.is_file():
        return DRIFT
    if path.read_text("utf-8-sig") != (HERE / "sshd-windows.conf").read_text("utf-8"):
        return DRIFT
    return OK if run(WINDOWS / "OpenSSH" / "sshd.exe", "-t") is not None else UNKNOWN


def service(name, windows_data):
    if WIN:
        value = windows_data["services"][name]
        return outcome(value) if type(value) is bool else UNKNOWN
    value = run("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", name)
    if value in {"inactive", "failed", "deactivating"}:
        return DRIFT
    return OK if value == "active" else UNKNOWN


def docker_ports(output):
    """docker ps --format '{{json .Ports}}' emits a JSON string for each container."""
    if output is None:
        return UNKNOWN
    for line in output.splitlines():
        ports = json.loads(line)
        if not isinstance(ports, str):
            return UNKNOWN
        for port in ports.split(","):
            if "->" not in port:
                if port.strip() and not re.fullmatch(r"\d+(?:-\d+)?/(?:tcp|udp|sctp)", port.strip()):
                    return UNKNOWN
                continue
            bind = port.split("->", 1)[0].strip().rsplit(":", 1)
            if len(bind) != 2 or not bind[0]:
                return UNKNOWN
            if not ipaddress.ip_address(bind[0].strip("[]")).is_loopback:
                return DRIFT
    return OK


def routes(prefs, ts):
    advertised = prefs["AdvertiseRoutes"]
    if advertised is None:
        advertised = []
    if not isinstance(advertised, list) or not all(isinstance(x, str) for x in advertised):
        return UNKNOWN
    desired = set(ts["routes"])
    if ts["exit_node"]:
        desired.update({"0.0.0.0/0", "::/0"})
    return outcome(set(advertised) == desired)


def backend(text):
    status = json.loads(text)["BackendState"]
    return outcome(status == "Running") if isinstance(status, str) and status else UNKNOWN


def remote_rules(cf, state):
    """Only GET configurations. Never retrieve a connector token or update the tunnel."""
    try:
        current = edge.api_client(cf, state).read()
    except (edge.PolicyError, OSError, ValueError):
        return UNKNOWN
    try:
        return outcome(edge.merge(current, cf, {}) == current)
    except edge.PolicyError:
        return DRIFT


def collect(config, remote=False):
    checks = {}
    src = config["ssh"]["source"]
    win_data = {}
    if WIN:
        ps = WINDOWS / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        raw = run(ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", HERE / "inspect.ps1")
        try:
            win_data = json.loads(raw) if raw else {}
            if not isinstance(win_data, dict):
                win_data = {}
        except ValueError:
            win_data = {}
        checks["ssh"] = checked(windows_ssh)
        checks["firewall"] = checked(windows_firewall, win_data.get("firewall"), src)
        docker = PROGRAMS / "Docker" / "docker.exe"
        endpoint = "npipe:////./pipe/docker_engine"
        ts_bin = PROGRAMS / "Tailscale" / "tailscale.exe"
    else:
        address = next(iter(ipaddress.ip_network(src).hosts()))
        spec = f"user={config['ssh']['ubuntu_user']},host=localhost,addr={address}"
        checks["ssh"] = checked(linux_ssh, run("/usr/sbin/sshd", "-T", "-C", spec), src)
        checks["firewall"] = checked(linux_firewall, run("/usr/sbin/ufw", "status", "verbose"), src)
        docker = "/usr/bin/docker"
        endpoint = "unix:///var/run/docker.sock"
        ts_bin = "/usr/bin/tailscale"
    checks["docker"] = checked(service, "docker", win_data)
    checks["ports"] = checked(docker_ports, run(docker, "--host", endpoint, "ps",
                                                "--format", "{{json .Ports}}"))
    ts = config["tailscale"]
    cf = config["cloudflare"]
    checks.update(dict.fromkeys(("mesh", "routes", "connector", "ingress"), SKIP))
    if ts:
        checks["mesh"] = checked(backend, run(ts_bin, "status", "--json"))
        checks["routes"] = checked(lambda: routes(json.loads(run(ts_bin, "debug", "prefs")), ts))
    if cf:
        checks["connector"] = checked(service, "Cloudflared" if WIN else "ztna-cloudflared", win_data)
        checks["ingress"] = checked(remote_rules, cf, STATE) if remote else UNKNOWN
    return checks

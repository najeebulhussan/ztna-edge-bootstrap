# ztna-edge-bootstrap

[![Verify](https://github.com/najeebulhussan/ztna-edge-bootstrap/actions/workflows/ci.yml/badge.svg)](https://github.com/najeebulhussan/ztna-edge-bootstrap/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Use one JSON file to set up Docker, key-only SSH and a scoped firewall on a fresh Ubuntu or Windows server. Advertise private routes through Tailscale and connect local web apps to an existing Cloudflare Tunnel. Both entry points start with an offline preview.

```mermaid
flowchart TB
  A["Administrator"] -->|"TCP 22 from management CIDR"| F["Host firewall"]
  F --> S["OpenSSH · public key"]
  B["Approved tailnet clients"] --> T["Tailscale"]
  T -->|"Approved routes"| N["Private subnet"]
  T -->|"Optional exit node"| I["Internet"]
  C["Web users"] --> X["Cloudflare Access"]
  X -->|"Outbound tunnel"| D["cloudflared · verify JWT"]
  D -->|"Loopback"| W["Web app or Docker port"]
```

[Change history](docs/history.md) · [Fleet audit](docs/fleet-audit.md) · [Deployment and recovery](docs/deployment.md) · [Security](SECURITY.md) · [Test runs](https://github.com/najeebulhussan/ztna-edge-bootstrap/actions)

## Try the preview

Clone this repository and run either command from its root. Preview uses Python 3.10+ with the standard library. It works without administrator rights, credentials or connectivity.

```bash
git clone https://github.com/najeebulhussan/ztna-edge-bootstrap.git
cd ztna-edge-bootstrap
./bootstrap.sh --plan --config examples/gateway.json
```

```powershell
.\bootstrap.ps1 -Plan -Config .\examples\gateway.json
```

```text
PLAN   Offline preview | no host or API changes
HOST   Docker Engine + OpenSSH | public keys only | forwarding disabled in SSH
RULE   Allow TCP/22 from 192.0.2.14/32 | default block inbound
MESH   tailscale set --advertise-routes=10.44.0.0/24,192.168.50.0/24 --advertise-exit-node=true
ROUTE  grafana.example.com -> http://127.0.0.1:3000 | Access JWT required
OTHER  http_status:404 | preserve unrelated rules | DNS unchanged
```

[Basic profile](examples/edge.json) enrolls in Tailscale without advertising routes. [Gateway profile](examples/gateway.json) demonstrates both routing options and a protected web application. Example addresses, IDs and audience tags are placeholders. Apply rejects the example SSH networks.

## Track what changed after deployment

Open an interactive history of **14 simulated audits across 12 servers**. Select any audit to review the configuration at that point, then open a finding to see when it first appeared and whether it returned after a fix.

```bash
python3 -IB audit.py demo --history --html changes.history.html
```

A missing report cannot close an earlier finding. The history view separates confirmed fixes from unavailable evidence and flags repeated snapshots. Export the filtered table as CSV, produce a Markdown handover or use the JSON output in a deployment gate.

[Archive and compare real audits](docs/history.md)

## Find drift across a fleet

Run the synthetic demo to try the **offline fleet dashboard** without credentials or a server. Open the resulting HTML file to filter exceptions, inspect the eight checks per host and export a CSV.

```bash
python3 -IB audit.py demo --html demo.fleet.html
```

For real hosts, use `./bootstrap.sh --audit` or `.\bootstrap.ps1 -Audit`. Each host compares its settings with the policy and can sign the snapshot with its own HMAC key. The reporting workstation checks each snapshot against the approved inventory and policy fingerprint. Missing hosts, stale reports and unknown results block a passing exit code.

[Collect snapshots and run the fleet gate](docs/fleet-audit.md) · [Example inventory](examples/fleet/inventory.json)

## Platform support

| Feature | Ubuntu Server 22.04, 24.04, 26.04 LTS | Windows Server 2022, 2025 x64 |
| --- | --- | --- |
| Entry point | Bash with systemd | Windows PowerShell 5.1 |
| Docker | Ubuntu docker.io or existing Docker CE | Static Docker Engine for Windows containers |
| SSH | Validated drop-in, root login off, CIDR restriction | OpenSSH capability, administrator key file, managed sshd_config |
| Firewall | UFW, scoped TCP/22, refuses unrelated rules | All profiles default block inbound, scoped TCP/22, stock SSH allow disabled |
| Mesh | tailscaled and forwarding sysctls when needed | Tailscale MSI and unattended mode |
| Tunnel | systemd dynamic user with a service credential | Windows service with an ACL-protected token file |

## Apply to a fresh host

Read the [deployment guide](docs/deployment.md) before applying. **Keep a recovery console open.** Verify the management address as seen by the server. Use a working SSH public key. The Windows profile replaces the SSH configuration and may restart SSH. Start on a disposable VM with a snapshot.

1. Copy an example to `edge.json`. Replace the SSH source, Ubuntu account and any enabled integration settings. Set an unused integration to `null`.
2. Prepare credentials outside the repository. Use a dedicated remotely managed tunnel with a Cloudflare Access application and a matching audience for each hostname.
3. Run the offline plan again. For Cloudflare, use `--check-cloud` or `-CheckCloud` to inspect remote conflicts before applying.
4. Apply with the matching platform command below. Confirm a second SSH connection before closing the console.

### Ubuntu

```bash
cp examples/edge.json edge.json
# Edit edge.json and verify the user's ~/.ssh/authorized_keys.
sudo install -d -m 0700 /etc/ztna-edge
# Provision tailscale.key and, if enabled, cf-api.token here as root with mode 0600.
./bootstrap.sh --config edge.json
sudo --preserve-env=SSH_CONNECTION ./bootstrap.sh --apply --console-ready --config edge.json
```

### Windows

Run from an elevated 64-bit Windows PowerShell console. Prepare sets up a private directory and a checksum-verified embedded Python runtime. A restart may be needed after enabling Containers. Re-run apply after the restart.

```powershell
Copy-Item .\examples\edge.json .\edge.json
.\bootstrap.ps1 -Prepare
# Edit edge.json, stage credentials and install your administrator public key.
.\bootstrap.ps1 -Plan -Config .\edge.json
.\bootstrap.ps1 -Apply -ConsoleReady -Config .\edge.json
```

Use `%ProgramFiles%\ZTNA-Edge` for secrets and `%ProgramData%\ssh\administrators_authorized_keys` for the administrator **public** key.

## What reapplying does

- Missing packages and services are installed. Unchanged SSH files skip reload. Failed SSH validation restores the previous configuration where applicable.
- An enrolled device keeps its identity. Empty routes and `exit_node: false` withdraw advertisements. A `null` integration leaves existing resources untouched.
- Cloudflare updates require a changed configuration. The merge preserves unrelated rules and origin settings, checks for drift before writing, backs up the prior configuration and verifies the result. Missing local entries never delete remote hostnames.
- The connector receives a file path. API credentials and enrollment keys stay out of command arguments and Git. A rotated connector token triggers a restart.

## Boundaries

- The operator owns DNS, Cloudflare Access policies, Tailscale grants and route approvals. Set up the Access application **before** creating a DNS record.
- Bind published application ports to loopback, for example `127.0.0.1:3000:3000`. Docker-published ports can bypass UFW. Check effective Windows policies and other allow rules separately.
- Target fresh hosts with a recovery console. Reapplying converges managed settings. Package installation, restarts and network changes do not form an atomic transaction.

## Verification

```bash
python3 -m unittest discover -s tests -v
bash tests/ubuntu.sh
```

```powershell
.\tests\windows.ps1
```

Tests use temporary keys, real SSH configuration parsing on Linux and mocked privileged or remote operations. They never enroll a machine or modify an account. Review the deployment on disposable VMs before using it on a production network.

[MIT license](LICENSE)

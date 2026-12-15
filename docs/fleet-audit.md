# Fleet audit

Run a read-only check on each server and compare the resulting files against your own inventory. The collector has no listening port, inbound control channel, remote shell or background scheduler. Run it after deployment, on a schedule you control, or during a change review.

## See the dashboard in a minute

From the repository root on a workstation with Python 3.10 or later, run the following command. On Windows, use `python` for `python3`.

```bash
python3 -IB audit.py demo --html demo.fleet.html --json-out demo.fleet.json
```

Open the HTML locally in a browser with JavaScript enabled. The 12 simulated servers include a changed firewall, externally bound ports, an expired snapshot and a missing server. Select **All exceptions**, select a server name to expand its checks, or search by ID or platform. **Export CSV** exports the current selection and **Print view** prints the filtered rows and expanded details. The overview always counts the full inventory. No remote scripts, fonts, analytics or network requests are required.

Demo always returns success after writing its output. Use `fleet` for enforcement.

## 1. Decide which servers should report

Copy [the example inventory and policies](../examples/fleet) to a protected directory on the reporting workstation. Keep a separate, approved copy of the actual configuration for each server here. For example, an inventory named `inventory.json` can contain these entries.

```json
{
  "branch-01": {"platform": "ubuntu", "config": "branch-01.json"},
  "branch-02": {"platform": "windows", "config": "branch-02.json"}
}
```

Each config path must resolve inside the inventory directory. Nodes may share a policy. IDs are lowercase DNS labels of up to 63 characters. Use pseudonyms if the report will travel outside the operations team. Set a maximum of 2,000 inventory entries per report. Example addresses must be replaced before collection.

The **policy fingerprint** covers the parsed configuration, including disabled integrations. Whitespace and object key order have no effect. Array order matters. A snapshot from the wrong platform or using a different configuration counts as drift even if its individual checks passed.

## 2. Prepare optional authentication

For a reporting pipeline, provision a separate HMAC-SHA256 key for each server. Generate 32 random bytes encoded as 64 hexadecimal characters. The reporting workstation needs a trusted, separate key directory with a file named `<node>.key` per server. Give each host only its own key through your existing secret manager.

For example, generate a key locally on a trusted Linux reporting workstation. This creates a new file and refuses to replace one.

```bash
umask 077
mkdir -p audit-keys
python3 -IB -c "import secrets,pathlib; pathlib.Path('audit-keys/branch-01.key').open('x').write(secrets.token_hex(32))"
```

On Ubuntu, install the key on the matching host as `/etc/ztna-edge/audit.key` with root ownership and mode 0600. On Windows, copy the ASCII key without a BOM into the protected directory created by `-Prepare`. Verify that only Administrators and SYSTEM can read it. Keep the key directory separate from the incoming report directory.

HMAC verification detects changes made without the correct key. A compromised host with its key can sign false results. A prior valid snapshot can be replayed within the freshness window. Use clock synchronization, restricted transport, short freshness limits and trusted inventory files. A report fingerprint or a signed snapshot does not establish independent proof of machine state.

## 3. Collect on each host

Use a fresh output path in an administrator-controlled directory for every run. The scripts refuse to overwrite files. Collection never calls apply, installs packages, changes firewall settings, enrolls machines or writes tunnel configuration. It writes only the requested snapshot.

### Ubuntu

```bash
sudo ./bootstrap.sh --audit --config edge.json --node branch-01 \
  --remote --sign-key /etc/ztna-edge/audit.key \
  --out /etc/ztna-edge/branch-01.audit.json
```

### Windows Server

Use an elevated 64-bit Windows PowerShell console on an already prepared host. This example assumes a basic policy with Cloudflare disabled.

```powershell
$State = "$env:ProgramFiles\ZTNA-Edge"
.\bootstrap.ps1 -Audit -Config .\edge.json -Node branch-02 -SignKey "$State\audit.key" -OutFile "$State\branch-02.audit.json"
$LASTEXITCODE
```

- Specify `--audit` as the first Bash argument. Omit `--out` or `-OutFile` for a terminal-only check.
- Use `--remote` or `-Remote` only on a host configured for Cloudflare. This permits a GET of the tunnel configuration with the protected `cf-api.token`. The probe never fetches a connector token. When Cloudflare is configured and remote access is omitted, ingress is **unknown**.
- For an unsigned local evaluation, omit the signing options on all hosts and omit `--keys` in the fleet command. Signed and unsigned snapshots cannot be mixed.
- Keep snapshot files from runs that exit 2 or 3. They contain the findings. Use your approved transfer mechanism to collect the files in a fresh directory for this cycle.

## 4. Check the full inventory

Run on the reporting workstation with a clean `reports` directory containing the current snapshots.

```bash
python3 -IB audit.py fleet reports --inventory inventory.json --keys audit-keys \
  --max-hours 24 --html current.fleet.html --json-out current.fleet.json
```

Only direct children named `*.audit.json` are scanned. Specify the output directory separately from incoming files. One snapshot per expected node is allowed. Invalid schemas, duplicate IDs or JSON keys, unexpected nodes, invalid signatures, symlink inputs and clocks more than five minutes in the future are rejected. If a report is missing it stays in the denominator. A directory with no reports cannot pass.

| Exit code | Meaning | Suggested pipeline action |
| --- | --- | --- |
| 0 | All managed checks passed and evidence is current | Continue |
| 1 | Invalid arguments, file or authentication failure | Investigate inputs and transport |
| 2 | At least one check, platform or policy differs | Review the mismatch |
| 3 | Incomplete evidence with no known drift | Collect missing, stale or inconclusive results again |

Known drift takes precedence over stale or incomplete data. Stale evidence retains its recorded checks and a stale flag. The default freshness limit is 24 hours. Use `--max-hours` to set 1 to 8,760 hours. The report clock and ages are fixed when you generate it. Rebuild to assess freshness later. Treat **every nonzero exit** as a failed gate.

## Follow changes over time

Add `--archive archive` to the fleet command to save a private cycle for comparison. After at least two collections, use [fleet change history](history.md) to inspect recurring findings, unverified fixes and changed controls.

## What each check covers

| Check | Evidence | Limit |
| --- | --- | --- |
| SSH | Ubuntu checks effective settings with `sshd -T` for the selected user and one representative source. Windows compares the managed template and runs `sshd -t`. | Does not establish that login works, the daemon is reachable or every Match context is safe. |
| Firewall | UFW must be active with default inbound deny and just the managed scoped TCP/22 allow. Windows checks the three active-store profile policies, the named management rule and the stock OpenSSH exception. | Does not prove the absence of unrelated Windows allow rules, other packet filters, cloud rules or bypass paths. |
| Engine | Docker service state | Running status cannot guarantee workload health. |
| Ports | Published bindings of running containers on the local Docker socket or named pipe. A non-loopback binding counts as drift. | Host networking and services outside Docker require separate review. |
| Mesh | Tailscale backend state | Does not verify membership in a particular tailnet or policy grants. |
| Routes | Local `AdvertiseRoutes` preferences, including both IPv4 and IPv6 defaults for an exit node | No route approval, forwarding or end-to-end connectivity test. Unsupported debug output is unknown. |
| Tunnel | Managed cloudflared service state | Does not prove connector health at the edge. |
| Ingress | Optional GET compares required hostnames, origins, Access checks and the fallback using the bootstrap merge rules. | Preserved unrelated rules are outside the baseline. No DNS or end-user Access authentication test. |

A disabled integration is **unmanaged**. Its prior resources may still exist. Unknown evidence never yields a passing result. Inspection errors suppress command output. Snapshots contain only the node label, platform, UTC collection time, policy hash, fixed check states, schema version and optional HMAC. Keep reports private because node labels, timestamps and failures may still reveal operational information.

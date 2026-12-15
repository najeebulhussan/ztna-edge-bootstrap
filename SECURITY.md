# Security policy

Use the current main branch for evaluation. Validate changes in a disposable environment with out-of-band access before a production rollout. The repository provides host bootstrap scripts. Your identity policies, DNS, network segmentation, endpoint security and ongoing patching determine the resulting access model.

## Reporting

Use GitHub private vulnerability reporting if enabled. Otherwise, open a minimal issue requesting a private contact channel. Keep exploit details, credentials, keys, real hostnames, logs and customer data out of public issues. Revoke exposed credentials immediately.

## Trust boundaries

- Review the commit before running elevated scripts. Keep the checkout, configuration and private state under trusted administrator control. A writable script directory is equivalent to administrator access.
- Only initial Ubuntu package installation downloads repository keys over HTTPS and adds signed-by APT sources for enabled missing integrations. Existing configured package sources must be trusted. Review repository signing keys against your deployment policy.
- Windows verifies the pinned embedded Python and cloudflared SHA-256 hashes, checks Tailscale's Authenticode publisher and checks Docker against its vendor-hosted checksum. The Docker manifest and archive come from the same provider. For stronger supply-chain controls, independently validate the digest before deployment.
- The bootstrap installs missing software. Maintain patch schedules for existing packages, Windows capabilities, embedded Python and static binaries. Review pinned versions and digests in [windows.ps1](lib/windows.ps1) before use. Plan downtime before replacing a running binary.
- Scope the API token to the intended account. Protect both the API and tunnel connector tokens, even though only the latter is used by the service. Remove the enrollment key after first use. Backups and tunnel ownership ledgers may contain sensitive network metadata.
- SSH keys are checked for parseability. The script cannot prove that the operator holds the corresponding private key. Keep a working console and test a second connection.
- Remote reconciliation has no distributed lock. Use a dedicated tunnel and one writer. All of its configured origins run on this connector. An existing remote origin may reach services that were never listed in local JSON.

Read the [deployment and recovery guide](docs/deployment.md) for controls, operational limits and recovery steps.

## Fleet evidence

Trust the inventory and the reporting workstation separately from incoming snapshots. Require a distinct private key per server with `--keys` when consuming reports from other machines. The default unsigned mode is for trusted local inputs. HMAC does not protect against a compromised endpoint or replay within the age limit. Prefer short-lived snapshots, a protected upload path and one empty incoming directory per reporting cycle.

Keep exported HTML, CSV and JSON files private. Reports contain operational metadata even though command output, service command lines, account IDs, IP addresses, hostnames from Cloudflare and API keys are excluded from the generated schema. Use pseudonymous node IDs. See [fleet audit limitations](docs/fleet-audit.md#what-each-check-covers).

## Historical evidence

Treat the archive as sensitive operational data. Use a directory writable only by the trusted reporting process. The per-cycle checksum detects corruption. In signed mode each node snapshot is verified again, but the directory membership and cycle timestamp are outside the node signature. Protect against omitted or replaced cycles with restricted storage and independent backups. Keep old verification keys private and start a separate archive on rotation. Review the [history trust model](docs/history.md#gate-and-evidence-handling).

# Deployment and recovery

Use a clean VM, a current snapshot and a working hypervisor or cloud console. Try the basic profile first. Keep SSH open in one window and test new connections in another. The bootstrap does not create a user, private key, Cloudflare account, DNS zone or tailnet.

## 1. Define the host

Start with [edge.json](../examples/edge.json) or [gateway.json](../examples/gateway.json). Put your copy at the repository root as `edge.json`, which Git ignores. Use UTF-8 JSON. Each key in the chosen profile is required. The parser rejects unknown fields and duplicate keys.

| Field | Value and effect |
| --- | --- |
| `ssh.ubuntu_user` | Existing non-root Ubuntu user. Windows validates the field for shared profiles and uses the administrators key file. |
| `ssh.source` | Canonical IPv4 management subnet from /24 to /32. Prefer a single /32. Use the address the server observes after NAT. |
| `tailscale` | `null` skips all mesh actions. An object makes the script responsible for the complete advertised route list and exit-node flag. |
| `tailscale.routes` | Up to 32 non-overlapping RFC 1918 IPv4 networks. An empty array clears subnet advertisements. |
| `tailscale.exit_node` | Use JSON `true` to offer internet egress or `false` to withdraw it. Clients still choose whether to use the exit node. |
| `cloudflare` | `null` skips the API and connector. An object enables both. |
| `cloudflare.account_id` | The Cloudflare account ID, 32 lowercase hexadecimal characters. |
| `cloudflare.tunnel_id` | UUID of an existing remotely managed tunnel with a readable configuration. |
| `cloudflare.team` | Team slug from the Access team domain. Use only the part before `.cloudflareaccess.com`. |
| `cloudflare.ingress` | One to 100 rules. Each requires a unique lowercase `hostname`, a loopback `service` and its Access application `aud` tag. |

Only HTTP and HTTPS origins on `127.0.0.1` with an explicit port are accepted. HTTPS requires a trusted certificate valid for the origin address. Avoid origins that depend on disabled TLS verification. No wildcard, path, SSH, RDP or arbitrary IP targets are generated.

### Before changing SSH

- Check the first address in `SSH_CONNECTION` when using SSH. The script checks this peer against the allowed CIDR when the variable is present. A console or remote desktop session provides no SSH peer to check.
- On Ubuntu, verify the selected account can sign in with its key and has the needed sudo rights. Check home directory ownership and permissions. The drop-in also restricts SSH at the daemon to the selected IPv4 source. Other SSH rules, Match blocks or systemd socket overrides may still affect access. Review any custom rules beforehand.
- On Windows, place a trusted administrator **public** key in `%ProgramData%\ssh\administrators_authorized_keys`. Create the `ssh` directory as Administrator if necessary. This is a shared administrator key file. The script grants only SYSTEM and the local Administrators group access. It takes ownership of the entire SSH configuration. Existing per-user authorized keys remain available for non-administrators.
- Use the initial management network until Tailscale is connected and approved. To switch to a tailnet source later, change the CIDR from the recovery console and test the approved client. Do not select a future, disconnected address for your only management path.

## 2. Stage secrets

Use a trusted secret manager or deploy files through an administrator-only channel. Use one line per file, ASCII without a BOM. Never keep private SSH keys in these directories.

| File | When needed |
| --- | --- |
| `tailscale.key` | First enrollment only. Use a short-lived, single-use key with the intended tags. Remove the file after enrollment. |
| `cf-api.token` | Cloudflare preview and apply. Scope to the intended account with Cloudflare Tunnel Write or the corresponding connector permission. No DNS or zone write permission is needed. |
| `tunnel.token` | Generated for the connector by the API. Keep protected for service restarts. |

**Ubuntu** uses `/etc/ztna-edge` owned by root, mode 0700. For example, when the source is a protected temporary mount, run only the lines for enabled integrations.

```bash
sudo install -d -m 0700 /etc/ztna-edge
sudo install -o root -g root -m 0600 /run/secrets/tailscale.key /etc/ztna-edge/tailscale.key
sudo install -o root -g root -m 0600 /run/secrets/cf-api.token /etc/ztna-edge/cf-api.token
```

**Windows** uses `%ProgramFiles%\ZTNA-Edge`. Run `.\bootstrap.ps1 -Prepare` first. It limits directory access to Administrators and SYSTEM and installs the private runtime. Copy secret files into the directory so they inherit its ACL. Moving files on the same volume can preserve unwanted ACLs. Review with `Get-Acl`. Avoid PowerShell transcripts when handling secrets.

## 3. Prepare the tunnel and mesh

1. Create a dedicated remotely managed tunnel. Begin with a 404 fallback. The connector runs every rule in this tunnel, including pre-existing origins. Verify that each is appropriate for this server. Keep other hosts and applications on separate tunnels.
2. Create a Cloudflare Access self-hosted application for each DNS name. Set an explicit allow policy for the intended identities. Copy each application audience tag and the team slug. The bootstrap requires Access JWT validation on its origins.
3. Before publishing DNS, run a read-only check with the configured token. A fresh tunnel without readable configuration must first be initialized through Cloudflare. A missing or forbidden API response never triggers a blind replacement.
4. Run the relevant apply command from the [README](../README.md). Confirm connector health. Create the proxied CNAME for the application in your zone pointing to `<tunnel-id>.cfargotunnel.com`. Test denied and allowed sessions. Check that reaching the host's public IP cannot bypass Access.
5. In Tailscale, approve the device, routes and exit node where required. Grant only the necessary sources and destinations. Check for overlapping local routes. Enabling exit service can send other users' traffic through this host and may incur bandwidth costs.

```bash
sudo ./bootstrap.sh --check-cloud --config edge.json
```

```powershell
.\bootstrap.ps1 -CheckCloud -Config .\edge.json
```

A successful read check establishes configuration compatibility. It cannot prove write permission, DNS availability, the Access policy, origin health or user authorization.

## 4. Verify and repeat

| Check | Ubuntu | Windows PowerShell |
| --- | --- | --- |
| SSH syntax | `sudo sshd -t` | `& "$env:WINDIR\System32\OpenSSH\sshd.exe" -t` |
| Firewall | `sudo ufw status verbose` | `Get-NetFirewallRule -Name ZTNA-Edge-SSH -PolicyStore ActiveStore \| Get-NetFirewallAddressFilter` |
| Docker daemon | `sudo docker version` | `& "$env:ProgramFiles\Docker\docker.exe" version` |
| Tailnet | `tailscale status` | `& "$env:ProgramFiles\Tailscale\tailscale.exe" status` |
| Connector | `systemctl status ztna-cloudflared` | `Get-Service Cloudflared` |

From an authorized client, verify a new key login, the intended private destination and any opted-in exit routing. From outside the allowed management range verify that SSH is unavailable. Check application access with and without authentication. Inspect firewall exceptions created by other software, Group Policy and container networking. Configure cloud security groups independently. UFW does not mediate every Docker or Tailscale path.

Repeat apply with the same config. Expect one named Windows rule or one managed UFW allow, no additional Tailscale enrollment, no SSH configuration reload, no duplicate ingress and no API PUT when the remote state matches. Service enablement and declarative firewall or routing commands can be repeated.

## Recovery and ownership

| Symptom | Recovery from the console |
| --- | --- |
| Windows needs a restart | Restart the host deliberately, then repeat apply. No automatic reboot is scheduled. |
| SSH fails on Ubuntu | Inspect `/etc/ssh/sshd_config.d/00-ztna-edge.conf`. Restore `sshd.previous` from the private state directory if applicable, or move the new drop-in out of the include directory. Validate with `sudo sshd -t` before reloading `ssh`. Check UFW separately. |
| SSH fails on Windows | Restore the prior `sshd.previous` into `%ProgramData%\ssh\sshd_config` when available. Check key ACLs and the source rule. Validate with `sshd.exe -t` before restarting `sshd`. |
| Mesh device awaits approval | Approve it in the tailnet admin console, verify it is running, then reapply. Stopped profiles are never reset automatically. |
| Cloudflare reports drift | Compare the remote rules with the local configuration and the per-tunnel JSON ledger. Resolve the conflict with the tunnel owner. Do not delete the ledger to force a takeover. |
| API write timed out or read-back failed | Inspect the tunnel before retrying. Compare the latest remote state with `previous-config.json` in private state. Restore reviewed settings through Cloudflare, accounting for other changes. No automatic rollback can safely preserve simultaneous edits. |
| Connector unavailable | Check the local origin and outbound connectivity. Inspect service status and the dashboard. A running process alone does not establish tunnel health. |

The API replaces the complete configuration. A second read narrows the race window but cannot eliminate concurrent edits. Use a single writer. Managed updates require unchanged known fields or an exact desired match. The previous snapshot is overwritten by the next attempted change. Back it up separately if you need longer retention.

### Withdraw or retire

- Set `routes` to `[]` and `exit_node` to `false`, then apply. Review forwarding sysctls manually because Docker or another router may still depend on them. Review `/etc/sysctl.d/99-ztna-edge.conf` and other forwarding settings before changing them.
- Removing a hostname from JSON leaves its remote route in place. Remove stale DNS and ingress through Cloudflare. Stop the connector, revoke its token and remove the service when retiring the host.
- Setting an integration to `null` only stops management. It does not revoke keys, remove rules, shut down services or delete cloud resources.

## Implementation references

- [Ubuntu OpenSSH server](https://documentation.ubuntu.com/server/how-to/security/openssh-server/) and [Microsoft OpenSSH configuration](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_server_configuration)
- [Docker Windows binaries](https://docs.docker.com/engine/install/binaries/) and [Docker packet filtering](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
- [Tailscale subnet routers](https://tailscale.com/docs/features/subnet-routers/how-to/setup), [exit nodes](https://tailscale.com/docs/features/exit-nodes/configure) and [Windows MSI](https://tailscale.com/docs/install/windows/msi)
- [Cloudflare setup](https://developers.cloudflare.com/tunnel/get-started/), [configuration replacement](https://developers.cloudflare.com/api/tunnels/config/methods/update/), [connector token](https://developers.cloudflare.com/api/tunnels/token/methods/get/) and [Access origin parameters](https://developers.cloudflare.com/tunnel/reference/origin-parameters/)
- [Cloudflare Linux repository](https://pkg.cloudflare.com/), [Tailscale packages](https://pkgs.tailscale.com/stable/), [Python embedded package](https://www.python.org/downloads/release/python-31411/) and [cloudflared release checksums](https://github.com/cloudflare/cloudflared/releases/tag/2026.12.0)

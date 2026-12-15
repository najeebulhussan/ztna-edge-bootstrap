#!/usr/bin/env bash
# Exercise real planning and sshd parsing. Mock privileged operations.
set -Eeuo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
source lib/ubuntu.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
STATE="$work"
src=10.1.2.3/32
./bootstrap.sh --config examples/gateway.json > "$work/plan"
grep -q -- '--advertise-exit-node=true' "$work/plan"
grep -q 'Access JWT required' "$work/plan"
if ./bootstrap.sh --bad >/dev/null 2>&1; then exit 1; fi
if ./bootstrap.sh --apply >/dev/null 2>&1; then exit 1; fi

ssh-keygen -q -N '' -t ed25519 -f "$work/host"
cat lib/sshd-ubuntu.conf > "$work/test.conf"
printf 'AllowUsers *@%s\n' "$src" >> "$work/test.conf"
/usr/sbin/sshd -t -f "$work/test.conf" -h "$work/host"
/usr/sbin/sshd -T -f "$work/test.conf" -h "$work/host" > "$work/effective"
for item in 'permitrootlogin no' 'passwordauthentication no' 'authenticationmethods publickey' \
    'disableforwarding yes' 'kbdinteractiveauthentication no' "allowusers *@$src"; do
    grep -qxF "$item" "$work/effective"
done

ufw() {
    echo "$*" >> "$work/fw"
    case "$*" in
        'show added') echo "${rules-}" ;;
        'status') echo 'Status: active' ;;
    esac
}
rules='ufw allow 22/tcp'
if (check_firewall) 2>/dev/null; then exit 1; fi
rules=''
check_firewall
configure_firewall
src=10.1.2.4/32
configure_firewall
configure_firewall
[[ $(grep -c 'delete allow' "$work/fw") == 1 ]]
[[ $(cat "$work/ssh-source") == "$src" ]]
! grep -q 'reset' "$work/fw" || exit 1

systemctl() { :; }
tailscale() {
    echo "$*" >> "$work/ts"
    if [[ $1 == status ]]; then echo '{"BackendState":"Running"}'; fi
}
routes=''
exit_node=false
configure_mesh
configure_mesh
[[ $(grep -c 'set --advertise-routes= --advertise-exit-node=false' "$work/ts") == 2 ]]
if grep -q 'auth-key' "$work/ts"; then exit 1; fi
echo 'PASS   Bash, OpenSSH, mock UFW and mock Tailscale'
./bootstrap.sh --audit --help > "$work/audit-help"
grep -q -- '--sign-key' "$work/audit-help"
python3 - "$work/effective" "10.1.2.3/32" <<'PY'
import sys
sys.path.insert(0, "lib")
import probes
with open(sys.argv[1], encoding="utf-8") as source:
    assert probes.linux_ssh(source.read(), sys.argv[2]) == "ok"
PY

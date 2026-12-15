#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
STATE=/etc/ztna-edge
CORE="$ROOT/lib/edge.py"
# shellcheck source=lib/ubuntu.sh
source "$ROOT/lib/ubuntu.sh"

usage() {
    echo 'Usage: bash bootstrap.sh [--plan | --check-cloud | --apply --console-ready] [--config FILE]'
    echo '       bash bootstrap.sh --audit --node ID --config FILE [--out FILE.audit.json] [--remote] [--sign-key FILE]'
}

if [[ ${1-} == --audit ]]; then
    shift
    exec python3 -I -B "$ROOT/audit.py" collect "$@"
fi

mode=plan
ack=no
config="$ROOT/examples/edge.json"
while (($#)); do
    case "$1" in
        --plan) mode=plan ;;
        --apply) mode=apply ;;
        --check-cloud) mode=check ;;
        --console-ready) ack=yes ;;
        --config) (($# >= 2)) || die 'Missing config path'; config=$2; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
[[ $mode != plan ]] || exec python3 -I "$CORE" plan "$config"
[[ $EUID == 0 ]] || die 'Use sudo for this operation.'
if [[ $mode == check ]]; then
    exec python3 -I "$CORE" check "$config" --state "$STATE"
fi
[[ $ack == yes ]] || die 'Verify a working public key and recovery console, then pass --console-ready.'
# shellcheck source=/dev/null
source /etc/os-release
[[ $ID == ubuntu && ( $VERSION_ID == 22.04 || $VERSION_ID == 24.04 || $VERSION_ID == 26.04 ) ]] ||
    die 'Apply supports Ubuntu Server 22.04, 24.04 or 26.04 LTS.'
[[ -d /run/systemd/system ]] || die 'A systemd host is required.'
umask 077
exec 9>/run/ztna-edge.lock
flock -n 9 || die 'Another apply is running.'
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp -- "$config" "$work/config.json"
config="$work/config.json"
peer=${SSH_CONNECTION-}
peer=${peer%% *}
python3 -I "$CORE" settings "$config" --peer "$peer" > "$work/settings"
field() { python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1" < "$work/settings"; }
admin=$(field user)
src=$(field source)
mesh=$(field mesh)
routes=$(field routes)
exit_node=$(field exit)
exit_node=${exit_node,,}
tunnel=$(field tunnel)
install -d -m 0700 "$STATE"
check_admin
if [[ $tunnel == True ]]; then
    python3 -I "$CORE" check "$config" --state "$STATE"
fi
if [[ $mesh == True ]]; then
    if [[ -e $STATE/tailscale.key ]]; then
        private_key "$STATE/tailscale.key"
    elif ! command -v tailscale >/dev/null || [[ $(mesh_status) != Running ]]; then
        die "Place the enrollment key in $STATE/tailscale.key (root, mode 600)."
    fi
fi
echo 'HOST   Installing missing packages'
ensure_packages
check_firewall
configure_ssh
configure_firewall
systemctl enable --now docker
if [[ $mesh == True ]]; then
    configure_mesh
fi
if [[ $tunnel == True ]]; then
    configure_tunnel
fi
echo 'DONE   Verify SSH from a second session before closing this one.'

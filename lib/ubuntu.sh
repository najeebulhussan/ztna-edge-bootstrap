#!/usr/bin/env bash
# Sourced by bootstrap.sh. No host changes at import time.
die() { echo "ERROR  $*" >&2; exit 1; }

private_key() {
    [[ -s $1 && ! -L $1 && $(stat -c '%u:%a' "$1") =~ ^0:(400|600)$ ]] ||
        die "Expected a root-owned private file (400/600) at $1"
}

check_admin() {
    local home key
    id "$admin" >/dev/null 2>&1 && [[ $(id -u "$admin") != 0 ]] ||
        die "Create the non-root account $admin first."
    home=$(getent passwd "$admin" | cut -d: -f6)
    key="$home/.ssh/authorized_keys"
    [[ -s $key && ! -L $key ]] || die "Install and test a key for $admin first."
    if command -v ssh-keygen >/dev/null; then
        ssh-keygen -lf "$key" >/dev/null || die 'No valid SSH public key found.'
    fi
}

installed() {
    [[ $(dpkg-query -W -f='${Status}' "$1" 2>/dev/null) == 'install ok installed' ]]
}

add_repository() {
    local name=$1 key_url=$2 line=$3
    curl --proto '=https' --fail --show-error --silent --max-time 60 \
        "$key_url" -o "$work/$name.gpg"
    install -m 0644 "$work/$name.gpg" "/usr/share/keyrings/ztna-$name.gpg"
    printf 'deb [signed-by=/usr/share/keyrings/ztna-%s.gpg] %s\n' "$name" "$line" > "$work/$name.list"
    install -m 0644 "$work/$name.list" "/etc/apt/sources.list.d/ztna-$name.list"
}

ensure_packages() {
    local pkg
    local -a base=() extra=()
    export DEBIAN_FRONTEND=noninteractive
    for pkg in ca-certificates curl openssh-server ufw; do
        installed "$pkg" || base+=("$pkg")
    done
    if ! installed docker.io && ! installed docker-ce; then
        base+=(docker.io)
    fi
    if (( ${#base[@]} )); then
        (umask 022; apt-get update; apt-get -y --no-remove install "${base[@]}")
    fi
    if [[ $mesh == True ]] && ! installed tailscale; then
        add_repository tailscale "https://pkgs.tailscale.com/stable/ubuntu/$VERSION_CODENAME.noarmor.gpg" \
            "https://pkgs.tailscale.com/stable/ubuntu $VERSION_CODENAME main"
        extra+=(tailscale)
    fi
    if [[ $tunnel == True ]] && ! installed cloudflared; then
        add_repository cloudflared https://pkg.cloudflare.com/cloudflare-main.gpg \
            'https://pkg.cloudflare.com/cloudflared any main'
        extra+=(cloudflared)
    fi
    if (( ${#extra[@]} )); then
        (umask 022; apt-get update; apt-get -y --no-remove install "${extra[@]}")
    fi
    check_admin
}

valid_ssh() {
    local effective item
    /usr/sbin/sshd -t || return 1
    effective=$(/usr/sbin/sshd -T -C "user=$admin,host=localhost,addr=${peer:-${src%/*}}") || return 1
    for item in 'authenticationmethods publickey' 'pubkeyauthentication yes' \
        'passwordauthentication no' 'kbdinteractiveauthentication no' \
        'permitrootlogin no' "allowusers *@$src" 'disableforwarding yes' 'port 22'; do
        grep -qxF "$item" <<<"$effective" || return 1
    done
    ! grep '^port ' <<<"$effective" | grep -qvxF 'port 22'
}

configure_ssh() {
    local dest=/etc/ssh/sshd_config.d/00-ztna-edge.conf
    local file="$work/sshd.conf"
    cat "$ROOT/lib/sshd-ubuntu.conf" > "$file"
    printf 'AllowUsers *@%s\n' "$src" >> "$file"
    install -d -m 0755 /etc/ssh/sshd_config.d /run/sshd
    if cmp -s "$file" "$dest"; then
        valid_ssh || die 'Effective SSH policy drifted. Review other SSH configuration.'
        systemctl enable --now ssh
        return
    fi
    if [[ -e $dest ]]; then
        cp -p "$dest" "$work/sshd.before"
        cp -p "$dest" "$STATE/sshd.previous"
    fi
    install -m 0644 "$file" "$dest.new"
    mv -f "$dest.new" "$dest"
    if valid_ssh && systemctl enable --now ssh && systemctl reload ssh; then
        echo 'SSH    Validated and reloaded key-only configuration'
    else
        if [[ -f $work/sshd.before ]]; then
            cp -p "$work/sshd.before" "$dest"
        else
            rm -f -- "$dest"
        fi
        systemctl reload ssh || echo 'Check SSH from the console.' >&2
        die 'SSH verification or reload failed. Restored the previous drop-in.'
    fi
}

check_firewall() {
    local listed
    listed=$(ufw show added)
    if grep '^ufw ' <<<"$listed" | grep -vF 'ztna-edge-ssh' | grep -q .; then
        die 'Unmanaged UFW rules found. Review them on this fresh-host profile. No reset performed.'
    fi
}

configure_firewall() {
    local previous=''
    if [[ -f $STATE/ssh-source ]]; then
        previous=$(cat "$STATE/ssh-source")
    fi
    # An allow must exist before we enable the deny-by-default policy.
    ufw allow in proto tcp from "$src" to any port 22 comment ztna-edge-ssh
    if [[ ! -f /etc/default/ufw ]] || ! grep -qx 'DEFAULT_INPUT_POLICY="DROP"' /etc/default/ufw; then
        ufw default deny incoming
    fi
    if ! ufw status | grep -q '^Status: active'; then
        ufw --force enable
    fi
    if [[ -n $previous && $previous != "$src" ]]; then
        ufw --force delete allow in proto tcp from "$previous" to any port 22
    fi
    printf '%s\n' "$src" > "$STATE/ssh-source"
    echo "UFW    SSH allowed from $src"
}

mesh_status() {
    local status
    status=$(tailscale status --json 2>/dev/null) || :
    python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("BackendState","Unknown"))' \
        <<<"$status" 2>/dev/null || echo Unknown
}

configure_mesh() {
    local state i
    systemctl enable --now tailscaled
    for i in {1..15}; do
        state=$(mesh_status)
        case $state in
            Running|NeedsLogin|Stopped|NeedsMachineAuth) break ;;
        esac
        sleep 1
    done
    if [[ $state == NeedsLogin ]]; then
        private_key "$STATE/tailscale.key"
        tailscale up --auth-key="file:$STATE/tailscale.key" --timeout=60s
    fi
    [[ $(mesh_status) == Running ]] || die 'Review Tailscale sign-in, stopped state or pending device approval.'
    if [[ -n $routes || $exit_node == true ]]; then
        printf '%s\n' 'net.ipv4.ip_forward = 1' 'net.ipv6.conf.all.forwarding = 1' > "$work/forwarding"
        if ! cmp -s "$work/forwarding" /etc/sysctl.d/99-ztna-edge.conf; then
            install -m 0644 "$work/forwarding" /etc/sysctl.d/99-ztna-edge.conf
        fi
        for i in net.ipv4.ip_forward net.ipv6.conf.all.forwarding; do
            if [[ $(sysctl -n "$i") != 1 ]]; then sysctl -w "$i=1"; fi
        done
    fi
    tailscale set "--advertise-routes=$routes" "--advertise-exit-node=$exit_node"
    echo 'MESH   Review advertised routes and grants in the Tailscale admin console.'
}

configure_tunnel() {
    local service=ztna-cloudflared.service
    local unit="/etc/systemd/system/$service"
    if systemctl is-active --quiet cloudflared.service; then
        die 'A cloudflared service is already running. Review connector ownership.'
    fi
    cloudflared tunnel run --help | grep -F -- '--token-file' >/dev/null ||
        die 'Upgrade cloudflared to a release with --token-file support.'
    python3 -I "$CORE" sync "$config" --state "$STATE"
    if ! cmp -s "$ROOT/lib/$service" "$unit"; then
        touch "$STATE/restart-needed"
        install -m 0644 "$ROOT/lib/$service" "$unit"
    fi
    if [[ -f $STATE/tunnel.next ]]; then
        touch "$STATE/restart-needed"
        mv -f "$STATE/tunnel.next" "$STATE/tunnel.token"
    fi
    private_key "$STATE/tunnel.token"
    if [[ -e $STATE/restart-needed ]]; then
        systemctl daemon-reload
        systemctl enable "$service"
        systemctl restart "$service"
        systemctl is-active --quiet "$service"
        rm -f "$STATE/restart-needed"
    else
        systemctl enable --now "$service"
    fi
}

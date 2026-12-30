#!/usr/bin/env bash
# Privileged Linux node setup. Run as root only from the reviewed owner checkout: sudo bash prepare.sh STEP ...
# Steps are idempotent and never replace an existing foreign registration, key or account.
set -euo pipefail
umask 022
REPO_ID='@REPO_ID@'
REPOSITORY='@REPOSITORY@'
SLUG='@SLUG@'
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPER="/opt/infra-${REPO_ID}"
STATE="/var/lib/infra-${REPO_ID}"
KEYS="/etc/ssh/infra_authorized_keys"
die() { echo "prepare: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root"
owner_ok() { [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && id "$1" >/dev/null 2>&1; }
id_ok() { [[ "$1" =~ ^[a-z][a-z0-9-]{0,39}$ ]]; }

packages() {
  export DEBIAN_FRONTEND=noninteractive
  install -d -m 0755 /etc/apt/keyrings
  . /etc/os-release
  if [[ ! -f /etc/apt/sources.list.d/tailscale.list ]]; then
    curl -fsSL "https://pkgs.tailscale.com/stable/ubuntu/${VERSION_CODENAME}.noarmor.gpg" -o /usr/share/keyrings/tailscale-archive-keyring.gpg
    curl -fsSL "https://pkgs.tailscale.com/stable/ubuntu/${VERSION_CODENAME}.tailscale-keyring.list" -o /etc/apt/sources.list.d/tailscale.list
  fi
  if [[ ! -f /etc/apt/sources.list.d/github-cli.list ]]; then
    curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o /etc/apt/keyrings/githubcli-archive-keyring.gpg
    chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list
  fi
  apt-get update -qq
  apt-get install -y -qq openssh-server tailscale gh curl ca-certificates >/dev/null
  systemctl enable --now tailscaled >/dev/null
}

hostname_set() {
  local name="$1"
  [[ "$name" =~ ^[a-z][a-z0-9-]{1,62}$ ]] || die "invalid hostname"
  if [[ -n "${WSL_DISTRO_NAME:-}" || -f /etc/wsl.conf ]]; then
    if ! grep -q '^\[boot\]' /etc/wsl.conf 2>/dev/null; then
      printf '\n[boot]\nsystemd=true\n' >> /etc/wsl.conf
    fi
  fi
  if ! grep -q '^\[network\]' /etc/wsl.conf 2>/dev/null; then
    printf '\n[network]\nhostname=%s\ngenerateHosts=true\n' "$name" >> /etc/wsl.conf
  elif ! grep -q "^hostname=${name}\$" /etc/wsl.conf; then
    die "existing [network] section in /etc/wsl.conf, review manually"
  fi
  hostnamectl set-hostname "$name" 2>/dev/null || hostname "$name"
}

setup_sshd() {
  install -d -m 0755 -o root -g root "$KEYS" /run/sshd
  cat > /etc/ssh/sshd_config.d/10-infra.conf <<EOF
# Managed by infra. Public keys only; per-user authorization lives in ${KEYS}.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
AuthorizedKeysFile .ssh/authorized_keys ${KEYS}/%u
EOF
  /usr/sbin/sshd -t
  systemctl enable --now ssh.socket >/dev/null 2>&1 || systemctl enable --now ssh >/dev/null
  systemctl restart ssh.socket 2>/dev/null || systemctl restart ssh
}

authorize() {
  # stdin: one line 'from="IP" ssh-ed25519 KEY comment'. Appends only, never rewrites other grants.
  local user="$1" line
  owner_ok "$user" || die "unknown account"
  read -r line
  line="${line%$'\r'}"
  [[ "$line" =~ ^from=\"100\.[0-9.]+\"(,restrict)?\ ssh-ed25519\ [A-Za-z0-9+/]{68}\ [a-z0-9@.:_-]+$ ]] || die "unexpected key line"
  local file="${KEYS}/${user}"
  touch "$file"; chmod 0644 "$file"
  grep -qxF "$line" "$file" || echo "$line" >> "$file"
}

sftp_scope() {
  # SFTP-only account: internal-sftp, chroot, no shell, no forwarding. Writable data directory inside the chroot.
  local user="$1" root="$2"
  [[ "$user" =~ ^[a-z][a-z0-9-]{1,30}$ && "$root" =~ ^/srv/[a-z0-9-]+$ ]] || die "invalid scope"
  id "$user" >/dev/null 2>&1 || useradd --system --home-dir "$root" --no-create-home --shell /usr/sbin/nologin "$user"
  install -d -m 0755 -o root -g root "$root"
  install -d -m 0750 -o "$user" -g "$user" "$root/data"
  cat > "/etc/ssh/sshd_config.d/20-infra-sftp-${user}.conf" <<EOF
# Managed by infra. ${user} may only use SFTP inside ${root}.
Match User ${user}
    ForceCommand internal-sftp -d /data
    ChrootDirectory ${root}
    PermitTTY no
    AllowTcpForwarding no
    X11Forwarding no
EOF
  install -d -m 0755 -o root -g root /run/sshd
  /usr/sbin/sshd -t
  systemctl restart ssh.socket 2>/dev/null || systemctl restart ssh
}

helper() {
  local owner="$1" target="$2"
  [[ -d /run/systemd/system ]] || die "systemd is required as PID 1 (on WSL enable [boot] systemd=true in /etc/wsl.conf)"
  owner_ok "$owner" && id_ok "$target" || die "invalid owner or device"
  loginctl enable-linger "$owner"
  id infra-runner >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/infra-runner --shell /bin/bash infra-runner
  install -d -m 0755 -o root -g root "$HELPER" "$STATE/peers"
  install -m 0755 -o root -g root "$HERE/job.sh" "$HERE/owner.sh" "$HELPER/"
  install -m 0644 -o root -g root "$HERE/verify.py" "$HELPER/"
  local uid; uid=$(id -u "$owner")
  printf '{"id":"%s","owner":"%s","machine":"%s"}\n' "$target" "$owner" "$(hostname)" > "$HELPER/self.json"
  install -m 0664 -o root -g infra-runner /dev/null "$STATE/request.json"
  install -m 0644 -o "$owner" -g "$owner" /dev/null "$STATE/result.json"
  cat > "/etc/systemd/system/infra-owner-${REPO_ID}.path" <<EOF
[Unit]
Description=infra fixed owner check request
[Path]
PathChanged=${STATE}/request.json
[Install]
WantedBy=multi-user.target
EOF
  cat > "/etc/systemd/system/infra-owner-${REPO_ID}.service" <<EOF
[Unit]
Description=infra fixed owner check (signs with the owner's agent, fixed commands only)
[Service]
Type=oneshot
User=${owner}
Environment=SSH_AUTH_SOCK=/run/user/${uid}/infra-agent.sock
ExecStart=/bin/bash ${HELPER}/owner.sh
TimeoutStartSec=60
EOF
  systemctl daemon-reload
  systemctl enable --now "infra-owner-${REPO_ID}.path" >/dev/null
}

pin_peer() {
  # stdin: JSON {"id","user","address","host_key"} for one approved peer.
  python3 - "$STATE/peers" <<'PY'
import json, re, sys
from pathlib import Path
peer = json.load(sys.stdin)
assert re.fullmatch(r"[a-z][a-z0-9-]{0,39}", peer["id"]) and re.fullmatch(r"[\w.-]{1,32}", peer["user"])
assert re.fullmatch(r"100\.\d+\.\d+\.\d+", peer["address"]) and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", peer["host_key"])
path = Path(sys.argv[1]) / (peer["id"] + ".json")
path.write_text(json.dumps({k: peer[k] for k in ("id", "user", "address", "host_key")}) + "\n")
path.chmod(0o644)
PY
}

runner() {
  # stdin: a short-lived registration token. Never written to disk outside the runner's own config.
  local target="$1" name="infra-$1" token dir="/opt/infra-runner-${REPO_ID}"
  [[ -d /run/systemd/system ]] || die "systemd is required as PID 1 (on WSL enable [boot] systemd=true in /etc/wsl.conf)"
  id_ok "$target" || die "invalid device"
  read -r token
  token="${token%$'\r'}"
  [[ -n "$token" ]] || die "missing registration token"
  id infra-runner >/dev/null 2>&1 || die "install the helper first"
  if systemctl list-unit-files "actions.runner.${SLUG}.${name}.service" --no-legend | grep -q .; then
    echo "runner already registered"; return 0
  fi
  [[ ! -e "$dir/.runner" ]] || die "different local registration exists, do not replace"
  install -d -m 0750 -o infra-runner -g infra-runner "$dir"
  local meta url digest file
  meta=$(curl -fsSL https://api.github.com/repos/actions/runner/releases/latest)
  url=$(python3 -c 'import json,sys; a=[x for x in json.load(sys.stdin)["assets"] if x["name"].startswith("actions-runner-linux-x64-") and x["name"].endswith(".tar.gz")]; assert len(a)==1 and a[0]["digest"].startswith("sha256:"); print(a[0]["browser_download_url"], a[0]["digest"][7:])' <<<"$meta")
  digest=${url#* }; url=${url% *}
  file=$(mktemp)
  curl -fsSL "$url" -o "$file"
  echo "${digest}  ${file}" | sha256sum -c --quiet
  tar -xzf "$file" -C "$dir"; rm -f "$file"
  chown -R infra-runner:infra-runner "$dir"
  "$dir/bin/installdependencies.sh" >/dev/null
  sudo -u infra-runner "$dir/config.sh" --unattended --url "https://github.com/${REPOSITORY}" --token "$token" \
    --name "$name" --labels "$name" --no-default-labels --work _work --disableupdate >/dev/null
  (cd "$dir" && ./svc.sh install infra-runner >/dev/null && ./svc.sh start >/dev/null)
}

step="${1:-}"; shift || true
case "$step" in
  packages) packages ;;
  hostname) hostname_set "$@" ;;
  sshd) setup_sshd ;;
  authorize) authorize "$@" ;;
  sftp-scope) sftp_scope "$@" ;;
  helper) helper "$@" ;;
  pin-peer) pin_peer ;;
  runner) runner "$@" ;;
  *) die "usage: prepare.sh packages|hostname NAME|sshd|authorize USER|sftp-scope USER /srv/NAME|helper OWNER DEVICE|pin-peer|runner DEVICE" ;;
esac

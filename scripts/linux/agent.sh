#!/usr/bin/env bash
# Owner-side setup, no root: device key, personal ssh-agent user service with the key loaded. Idempotent.
set -euo pipefail
umask 077
dir="$HOME/.ssh/infra-device"
key="$dir/id_ed25519"
mkdir -p "$dir"
if [[ ! -f "$key" ]]; then
  ssh-keygen -q -t ed25519 -N '' -C "infra-device@$(hostname)" -f "$key"
fi
unit="$HOME/.config/systemd/user/infra-agent.service"
mkdir -p "$(dirname "$unit")"
cat > "$unit" <<EOF
[Unit]
Description=infra personal ssh-agent with the device key
[Service]
Type=simple
ExecStartPre=/bin/rm -f %t/infra-agent.sock
ExecStart=/usr/bin/ssh-agent -D -a %t/infra-agent.sock
ExecStartPost=/bin/sh -c 'for i in 1 2 3 4 5; do [ -S %t/infra-agent.sock ] && break; sleep 1; done; SSH_AUTH_SOCK=%t/infra-agent.sock /usr/bin/ssh-add -q ${key}'
Restart=on-failure
[Install]
WantedBy=default.target
EOF
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
systemctl --user daemon-reload
systemctl --user enable --now infra-agent.service >/dev/null
SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/infra-agent.sock" ssh-add -T "$key.pub"
echo "agent ready"

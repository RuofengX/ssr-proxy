#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
cargo build --release

install -Dm755 target/release/ssr-proxy "$HOME/.local/bin/ssr-proxy"
install -Dm644 packaging/ssr-proxy.service "$HOME/.config/systemd/user/ssr-proxy.service"

if [ ! -f "$HOME/.config/ssr-proxy.env" ]; then
    install -Dm600 packaging/ssr-proxy.env.example "$HOME/.config/ssr-proxy.env"
    echo "Created $HOME/.config/ssr-proxy.env. Set SUB_URL, then run:"
    echo "  systemctl --user daemon-reload"
    echo "  systemctl --user enable --now ssr-proxy.service"
    exit 0
fi

systemctl --user daemon-reload
systemctl --user enable --now ssr-proxy.service
systemctl --user --no-pager status ssr-proxy.service | head -15

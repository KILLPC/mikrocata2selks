#!/bin/bash
# Independently manage the beta antivirus service; never run the full installer for this.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
AV="$ROOT/icapclamav/compose.yaml"
PROXY="$ROOT/icapsuricata/sslproxy/docker-compose.yaml"
CONF="$ROOT/icapsuricata/sslproxy/sslproxy.conf"
MODE=${1:-}
case "$MODE" in install|enable|disable) ;; *) echo "Usage: $0 {install|enable|disable}" >&2; exit 2;; esac
# One manager at a time; no repo lock files.
exec 9>/run/lock/mikrocata-icapclamav.lock
flock -n 9 || { echo 'Another antivirus management operation is running.' >&2; exit 1; }
if [[ "$MODE" = install ]]; then
    docker compose -f "$AV" config --quiet
    docker compose -f "$AV" up -d --build --wait --wait-timeout 900 icapclamav
    MODE=enable
fi
if [[ "$MODE" = enable ]]; then
    [[ $(docker inspect -f '{{.State.Health.Status}}' icapclamav) = healthy ]] || { echo 'ICAPClamAV is not healthy; configuration unchanged.' >&2; exit 1; }
fi
# Existing SSLproxy must be running (its entrypoint prepares CA files on fresh installs).
[[ $(docker inspect -f '{{.State.Running}}' sslproxy) = true ]] || { echo 'Start SSLproxy first.' >&2; exit 1; }
python3 "$ROOT/icapclamav/toggle-sslproxy.py" "$CONF" "$MODE" "$PROXY"

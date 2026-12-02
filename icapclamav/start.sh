#!/bin/bash
set -euo pipefail
pids=()
cleanup() {
  trap - TERM INT EXIT
  if ((${#pids[@]})); then
    kill -TERM "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
umask 077
mkdir -p /var/tmp/clamd /var/tmp/icap
# Never run two freshclam processes against the same volume.
if ! compgen -G '/var/lib/clamav/main.c[lv]d' >/dev/null || ! compgen -G '/var/lib/clamav/daily.c[lv]d' >/dev/null; then
  echo 'Downloading initial ClamAV signatures (persistent volume)...'
  timeout 600 freshclam --stdout &
  pids+=("$!")
  wait "${pids[0]}"
  pids=()
fi
clamd --config-file=/etc/clamav/clamd.conf &
pids+=("$!")
for ((i=0;i<120;i++)); do
  kill -0 "${pids[0]}" || exit 1
  if clamdscan --ping=1 >/dev/null 2>&1; then break; fi
  sleep 2
done
clamdscan --ping=1 >/dev/null
# Signature updates are persistent; clamd SelfCheck reloads them.
freshclam --daemon --foreground --stdout &
pids+=("$!")
touch /run/icapclamav/{server,access}.log
tail -n +1 -F /run/icapclamav/{server,access}.log &
pids+=("$!")
c-icap -N -D -f /etc/c-icap/icapclamav.conf &
pids+=("$!")
echo 'ICAPClamAV starting on loopback port 1345'
# Any worker exit stops the pilot instead of leaving a partially working service.
wait -n "${pids[@]}" || true
exit 1

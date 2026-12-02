#!/bin/bash
set -euo pipefail
D=$(mktemp -d /var/tmp/icap-test.XXXXXX)
trap 'rm -rf -- "$D"' EXIT
printf '%s\n' 'DamiNet harmless clean test' > "$D/clean.txt"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$D/eicar.txt"
echo '===== CLAMD CLEAN ====='
clamdscan --no-summary "$D/clean.txt"
echo '===== CLAMD EICAR (expected exit 1) ====='
rc=0
clamdscan --no-summary "$D/eicar.txt" || rc=$?
test "$rc" = 1
echo '===== ICAP OPTIONS ====='
c-icap-client -i 127.0.0.1 -p 1345 -s virus_scan -v
echo '===== ICAP CLEAN ====='
c-icap-client -i 127.0.0.1 -p 1345 -s virus_scan -v -resp http://example.invalid/clean.txt -f "$D/clean.txt" -o "$D/clean.response"
echo '===== ICAP EICAR ====='
c-icap-client -i 127.0.0.1 -p 1345 -s virus_scan -v -resp http://example.invalid/eicar.txt -f "$D/eicar.txt" -o "$D/eicar.response"
echo '===== EICAR RESPONSE BODY (first 1 KiB) ====='
if test -f "$D/eicar.response"; then head -c 1024 "$D/eicar.response"; echo; fi
echo 'Inspect the ICAP/HTTP statuses and virus_scan action in container logs; ICAP 200 alone does not prove blocking.'

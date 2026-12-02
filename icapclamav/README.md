# ICAPClamAV v0.1 — standalone pilot

Debian trixie packages, one clamd engine shared by c-icap workers over a Unix socket. ARM64/AMD64 builds use native Debian packages. Runs as clamav, no host filesystem mounts except the three read-only config files, persistent Docker signature volume. Host network, ICAP bound exclusively to IPv4 loopback port 1345. No clamd TCP listener. No SSLproxy or firewall changes. Never use as production protection until end-to-end testing succeeds.

## Run
Extract into a new directory, confirm port 1345 is unused, then `docker compose config --quiet && docker compose build && docker compose up -d`. Inspect `docker compose logs -f` and `docker compose ps`. Initial signature download requires Internet access; on error, inspect logs before retrying. Do not repeatedly retry a CDN rate limit.

## Verify
`docker exec icapclamav clamdscan --ping=1`
`docker exec -i icapclamav bash -s < test-icap.sh`
`docker logs --tail 100 icapclamav`
`docker stats --no-stream icapclamav`

Clean and harmless EICAR test objects are generated only inside the container and removed afterwards. Clamd detection alone does not prove that the ICAP client or SSLproxy blocks delivery. Review the encapsulated HTTP status, returned body and scan action. Test archives, limits, reload and failures before inline deployment.

## Limits and caveats
Pilot cap: 3 GiB memory including tmpfs/cache, no additional swap, 2 CPU cores. Two clamd scan workers, 4 ICAP worker threads, 50 MiB object cap, 150 MiB expanded scan budget, no early delivery for objects selected for scanning. Concurrent DB reload disabled (temporary scan interruptions possible). Initial scan-type list is limited to the configured types. Over-limit/unsupported/encrypted content may not be scanned; never label it clean merely because it passed. ICAP logs are temporary and bounded by the 16 MiB runtime tmpfs; this is a short test, not a long-running logging design. The standalone pilot originally disabled automatic restart; this beta integration uses unless-stopped. No production service changes. `docker compose down` stops the pilot and retains the signature volume; do not use `-v` unless you intend to delete signatures.

## Validation
Shell syntax and YAML parsed locally; Docker engine not available in the authoring environment, so actual build, daemon startup, scan results, memory and SSLproxy compatibility require host-side validation. Configuration uses Debian c-icap 0.5.x and ClamAV documentation; not yet production tested.

## Beta repository integration

The standalone ARM64 pilot on damiserver passed clean/EICAR clamd and ICAP tests; the ICAP EICAR response contained HTTP 403. Reported idle container memory was about 972 MiB. End-to-end HTTPS inspection through SSLproxy and ICAPSuricata was successfully validated on ARM64 using TLS 1.3. The EICAR ZIP download was blocked with HTTP 403, while legitimate traffic returned HTTP 200. The committed proxy template has three commented `Icap` lines for port 1345 (IPv4 HTTPS, IPv6 HTTPS and HTTP). The line uses the short ICAP form from SSLproxy's author's chaining example (https://forum.suricata.io/t/update-on-icap-integration-proposal-working-implementation-of-sslproxy-icap-branch-icapsuricata-libsuricata-service/6357/11), with the local `virus_scan` service, 60 second parser-validated timeout with successful basic runtime inspection and 1024 preview. Exact installed build semantics, scan limits, buffering, error policy and performance must be verified before relying on protection. Both request and response adaptation are configured in this beta candidate.

Fresh installations: select SSLproxy in easyinstall option 2, then choose ICAPClamAV. Existing installations should NOT rerun the full installer; use `sudo bash icapclamav/manage.sh install` from the repository root. This builds/starts only ICAPClamAV, waits for health, validates a candidate with the running SSLproxy binary (`-Q`), and recreates only SSLproxy. Expect a brief interruption. It retains a recovery config in `/var/tmp` and attempts rollback if proxy recreation fails. `sudo bash icapclamav/manage.sh enable` activates an already healthy antivirus; `sudo bash icapclamav/manage.sh disable` comments its three directives without stopping the scanner. To stop the scanner, disable inspection first, then `docker compose -f icapclamav/compose.yaml down`. Uninstall stops SSLproxy before antivirus and preserves the signature volume. The beta Compose restart policy is `unless-stopped` (replaces pilot `no`); no new host services. The pilot logging/scan-type limitations above remain, so monitor runtime tmpfs use and do not treat passed/skipped objects as proven clean. On fresh install the base SSLproxy starts before antivirus activation so its certificates exist for config testing. If antivirus setup fails, newly enabled directives are not installed; an already active configuration is not silently disabled.

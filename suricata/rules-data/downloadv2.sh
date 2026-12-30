#!/bin/bash
set -o pipefail
# Never trace the URLhaus credential.
set +x
# BEGIN PER-SOURCE DOWNLOAD MODE
DOWNLOAD_ONLY=0
case "$#" in
    0)
        ;;
    1)
        if [[ "$1" != "0" ]]; then
            echo "Usage: $0 [0]  (0 = download only; no argument = download and apply)" >&2
            exit 64
        fi
        DOWNLOAD_ONLY=1
        ;;
    *)
        echo "Usage: $0 [0]  (0 = download only; no argument = download and apply)" >&2
        exit 64
        ;;
esac
# END PER-SOURCE DOWNLOAD MODE

wd=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || exit 1
wdicap="$wd/../../icapsuricata/rules-data"

# The installer, cron and portal callers all share this lock. The apply
# transaction has its own existing lock, so it remains independent.
if [[ "$EUID" -ne 0 ]]; then
    echo "Run the rule downloader as root." >&2
    exit 1
fi
cd "$wd" || exit 1
mkdir -p "$wd/rules" "$wdicap/rules" || exit 1
exec 9>/run/lock/mikrocata2selks-download-rules.lock || exit 1
if ! flock -n 9; then
    echo "Another ruleset download is already running; refusing to overlap." >&2
    exit 75
fi

# Download to a temporary file first. HTTP errors/empty downloads must not
# overwrite previously working rules. Keep the existing source filenames.
download_file() {
    local label="$1" destination="$2" temp
    shift 2
    temp=$(mktemp "$destination.tmp.XXXXXX") || return 1
    if curl -q --fail --location --silent --show-error --retry 2 \
        --connect-timeout 15 --max-time 7200 --output "$temp" "$@" &&
        [[ -s "$temp" ]] && chmod 0644 "$temp" && mv -fT "$temp" "$destination"; then
        echo "Downloaded: $label"
        return 0
    fi
    rm -f -- "$temp"
    echo "WARNING: Download failed for $label; previous file retained." >&2
    return 1
}

download_archive() {
    local label="$1" destination="$2" url="$3" temp
    # Validate that the downloaded archive can be listed before extracting it.
    temp=$(mktemp "$destination.tmp.XXXXXX") || return 1
    if curl -q --fail --location --silent --show-error --retry 2 \
        --connect-timeout 15 --max-time 7200 --output "$temp" "$url" &&
        tar -tf "$temp" >/dev/null &&
        tar -xf "$temp" -C "$wd" &&
        chmod 0644 "$temp" && mv -fT "$temp" "$destination"; then
        echo "Downloaded and extracted: $label"
        return 0
    fi
    rm -f -- "$temp"
    echo "WARNING: Download/extraction failed for $label." >&2
    return 1
}

download_urlhaus() {
    local key_file="/opt/mikrocata2selks-secrets/urlhaus-auth.key" key metadata
    if [[ -L "$key_file" ]]; then
        echo "WARNING: URLhaus key file must not be a symbolic link." >&2
        return 1
    fi
    if [[ ! -s "$key_file" ]]; then
        echo "URLhaus skipped: no authentication key configured."
        return 0
    fi
    metadata=$(stat -c '%u:%a' "$key_file") || return 1
    if [[ "$metadata" != "0:600" && "$metadata" != "0:400" ]]; then
        echo "WARNING: URLhaus key file must be owned by root with mode 0600 or 0400." >&2
        return 1
    fi
    IFS= read -r key < "$key_file" || [[ -n "$key" ]] || return 1
    if [[ ! "$key" =~ ^[A-Za-z0-9._~-]+$ ]]; then
        echo "WARNING: Invalid URLhaus credential format." >&2
        return 1
    fi
    # Feed the credential-bearing URL through curl's stdin configuration,
    # not command-line arguments, logs or an environment variable.
    printf 'url = "https://urlhaus-api.abuse.ch/v2/files/exports/%s/urlhaus_ids_suricata.rules"\n' "$key" |
        download_file "URLhaus" "$wd/rules/ids.rules" --config - 2>/dev/null || {
            echo "WARNING: URLhaus download failed; previous file retained." >&2
            return 1
        }
}

# Download all required Antiphishing files before touching either engine.
download_antiphishing() (
    local stage base name
    stage=$(mktemp -d "$wd/.antiphishing-download.XXXXXX") || exit 1
    trap 'rm -rf -- "$stage"' EXIT
    base=https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main
    for name in antiphishing.rules phishing.lst phishing_ips.lst; do
        download_file "Antiphishing $name" "$stage/$name" "$base/$name" || exit 1
    done
    python3 "$wd/antiphishing_datasets.py" "$stage" "$wd/rules" "$wdicap/rules" || exit 1
    echo "Antiphishing rules and datasets published to both engines."
)

# Keep the established sources. A single unavailable feed does not prevent
# applying the available rules; report a partial update as a nonzero result.
failures=0
download_archive "Emerging Threats" "$wd/emerging.rules.tar.gz" https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz || failures=$((failures + 1))
download_file "SSL blacklist" "$wd/rules/sslblacklist.rules" https://sslbl.abuse.ch/blacklist/sslblacklist.rules || failures=$((failures + 1))
download_file "JA3 fingerprints" "$wd/rules/ja3_fingerprints.rules" https://sslbl.abuse.ch/blacklist/ja3_fingerprints.rules || failures=$((failures + 1))
download_archive "Stamus lateral" "$wd/stamus-lateral.rules" https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz || failures=$((failures + 1))
download_antiphishing || failures=$((failures + 1))
download_file "ETN aggressive" "$wd/rules/etn_aggressive.rules" https://security.etnetera.cz/feeds/etn_aggressive.rules || failures=$((failures + 1))
download_urlhaus || failures=$((failures + 1))
download_file "PT open" "$wd/rules/ptopen.rules" -A "Mozilla/5.0" https://ptrules.com/files/ptopen-all.rules || failures=$((failures + 1))

# BEGIN PER-SOURCE DOWNLOAD/APPLY SPLIT
if [[ "$DOWNLOAD_ONLY" -eq 1 ]]; then
    echo "Download stage complete. Apply and post-apply log rotation skipped (download-only mode)."
else
    # Never report successful initial activation if no active source rules exist.
    have_rules=0
    for source in "$wd"/rules/*.rules; do
        case "$source" in
            *.suricata.rules|*.icapsuricata.rules) continue ;;
        esac
        if [[ -f "$source" ]] && grep -Eq '^[[:space:]]*(alert|drop|pass|reject|rejectsrc|rejectdst|rejectboth|log|activate|dynamic|sdrop)[[:space:]]' "$source"; then
            have_rules=1
            break
        fi
    done
    if [[ "$have_rules" -ne 1 ]]; then
        echo "ERROR: No active source rules available; apply was not attempted." >&2
        exit 1
    fi
    if ! bash "$wd/applyruleset.sh"; then
        echo "ERROR: Ruleset apply/reload failed; inspect the preceding output." >&2
        exit 1
    fi
    # Keep the existing post-apply log rotation, without masking apply failure.
    docker exec suricata logrotate -vf /etc/logrotate.d/suricata ||
        echo "WARNING: Suricata log rotation failed after apply." >&2
    docker exec icapsuricata logrotate -vf /etc/logrotate.d/suricata ||
        echo "WARNING: ICAPSuricata log rotation failed after apply." >&2
    echo "Ruleset apply succeeded; reload requested for both engines."
fi
# END PER-SOURCE DOWNLOAD/APPLY SPLIT

if [[ "$failures" -ne 0 ]]; then
    echo "WARNING: $failures source update(s) failed; see preceding output." >&2
    exit 1
fi

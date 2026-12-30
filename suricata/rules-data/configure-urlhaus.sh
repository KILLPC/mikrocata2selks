#!/bin/bash
set +x
configure_urlhaus_key() (
    set +x
    if [[ "$EUID" -ne 0 ]]; then
        echo "Run this configuration helper as root." >&2
        return 1
    fi
    local config_dir="/opt/mikrocata2selks-secrets" key temp
    local key_file="$config_dir/urlhaus-auth.key"
    echo "URLhaus authentication key (https://urlhaus.abuse.ch/)."
    if [[ -L "$config_dir" || -L "$key_file" ]]; then
        echo "ERROR: URLhaus credential path must not be a symbolic link." >&2
        return 1
    fi
    if [[ -s "$key_file" ]]; then
        echo "A key is already configured. Press Enter to retain it."
    else
        echo "Press Enter to skip URLhaus and download the other sources."
    fi
    while true; do
        if ! IFS= read -r -s -p "URLhaus authentication key: " key; then
            echo
            echo "No key entered; leaving the existing configuration unchanged."
            return 0
        fi
        echo
        [[ -z "$key" ]] && return 0
        if [[ "$key" =~ ^[A-Za-z0-9._~-]+$ ]]; then
            break
        fi
        echo "Invalid key: use only URL-safe characters. Try again or press Enter."
    done
    umask 077
    install -d -m 0700 -o root -g root "$config_dir" || return 1
    temp=$(mktemp "$config_dir/.urlhaus-auth.XXXXXX") || return 1
    if ! printf '%s\n' "$key" > "$temp" || ! chmod 0600 "$temp" || ! mv -fT "$temp" "$key_file"; then
        rm -f -- "$temp"
        echo "ERROR: Unable to save URLhaus authentication key." >&2
        return 1
    fi
    echo "URLhaus key saved securely."
)

configure_urlhaus_key

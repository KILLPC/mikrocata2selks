#!/bin/bash
# easyinstall.sh - A script to install Mikrocata for Clear NDR

install_dependencies() {
    echo "--- Install required package ---"
    apt-get install ca-certificates curl wget unzip tcpdump gnupg lsb-release build-essential python3-pip python3-pyinotify python3-ujson python3-librouteros python3-requests git htop libpcap-dev -y
}

install_base_components() {
    echo "--- Installing base components ---"
    PATH_GIT_MIKROCATA=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )

    HOW_MANY_MIKROTIK=$(( $HOW_MANY_MIKROTIK - 1 ))

    if ! docker -v &>/dev/null; then
        echo "--- Installing docker ---"
        curl -fsSL https://get.docker.com/ | sh
    else
        echo "--- Docker already installed ---"
    fi

    echo "--- Install packet sniffer interface ---"
    wget -P /opt https://github.com/thefloweringash/tzsp2pcap/archive/master.zip
    cd /opt
    unzip -o /opt/master.zip
    cd /opt/tzsp2pcap-master/
    make
    make install

    wget -P /opt https://github.com/appneta/tcpreplay/releases/download/v4.6.4/tcpreplay-4.6.4.tar.gz
    cd /opt
    tar -xf /opt/tcpreplay-4.6.4.tar.gz -C /opt
    cd /opt/tcpreplay-4.6.4/
    ./configure
    make
    make install

    num=0
    while [ $num -le $HOW_MANY_MIKROTIK ]
    do
        echo "--- Creating interface ---"
        cp $PATH_GIT_MIKROCATA/tzsp.netdev /etc/systemd/network/tzsp$num.netdev
        cp $PATH_GIT_MIKROCATA/tzsp.network /etc/systemd/network/tzsp$num.network
        cmd="tzsp$num"
        sed -i "s/tzsp0/$cmd/g" /etc/systemd/network/tzsp$num.netdev
        sed -i "s/tzsp*/$cmd/g" /etc/systemd/network/tzsp$num.network
        cmd="25$num"
        sed -i "s/254/$cmd/g" /etc/systemd/network/tzsp$num.network
        num=$(( $num + 1 ))
    done
    systemctl enable systemd-networkd
    systemctl restart systemd-networkd

    port=37008
    num=0
    while [ $num -le $HOW_MANY_MIKROTIK ]
    do
        echo "--- Create service for interface dummy ---"
        cp $PATH_GIT_MIKROCATA/TZSPreplay@.service /etc/systemd/system/TZSPreplay$port@.service
        cmd="tzsp2pcap -p $port"
        sed -i "s/tzsp2pcap/$cmd/g" /etc/systemd/system/TZSPreplay$port@.service
        systemctl enable --now TZSPreplay$port@tzsp$num.service
        num=$(( $num + 1 ))
        port=$(( $port + 1 ))
    done

    num=0
    while [ $num -le $HOW_MANY_MIKROTIK ]
    do
        echo "--- Installing Mikrocata and his service ---"
        cp $PATH_GIT_MIKROCATA/mikrocata.py /usr/local/bin/mikrocataTZSP$num.py
        chmod +x /usr/local/bin/mikrocataTZSP$num.py
        sed -i "s/tzsp0/tzsp$num/g" /usr/local/bin/mikrocataTZSP$num.py
        mkdir -p /var/lib/mikrocata
        touch /var/lib/mikrocata/savelists-tzsp$num.json
        touch /var/lib/mikrocata/uptime-tzsp$num.bookmark
        touch /var/lib/mikrocata/ignore-tzsp$num.conf
        cp $PATH_GIT_MIKROCATA/mikrocata.service /etc/systemd/system/mikrocataTZSP$num.service
        cmd="mikrocataTZSP$num.py"
        sed -i "s/mikrocata.py/$cmd/g" /etc/systemd/system/mikrocataTZSP$num.service
        systemctl enable --now mikrocataTZSP$num.service
        num=$(( $num + 1 ))
    done
    cd $PATH_GIT_MIKROCATA
}

install_clear_ndr() {
    echo "--- Clear NDR Installer ---"

    # Validate Clear NDR installation path
    while true; do
        read -e -p "Enter the installation path for Clear NDR: " -i "/root/NDR" PATH_NDR
        if [[ -n "$PATH_NDR" && "$PATH_NDR" =~ ^[a-zA-Z0-9/_.-]+$ ]]; then
            break
        else
            echo "Error: Please enter a valid path (no spaces or special characters except /, -, ., _)"
        fi
    done
    mkdir -p $PATH_NDR

    echo "--- DISCLAIMER: Only one Mikrotik device is officially supported. ---"
    echo "--- Multiple Mikrotik devices can be configured manually (will be documented in future updates). ---"
    sleep 3
    HOW_MANY_MIKROTIK=1

    PATH_GIT_MIKROCATA=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
    sed -i '/NDR_SURICATA_LOG_PATH=/c\NDR_SURICATA_LOG_PATH="'$PATH_NDR'/config/containers-data/suricata/logs/"' "$PATH_GIT_MIKROCATA/mikrocata.py"

    install_dependencies
    install_base_components

    echo "--- Installing Stamus Clear NDR ---"
    wget https://dl.clearndr.io/stamusctl-linux-amd64 -O /usr/local/bin/stamusctl
    chmod +x /usr/local/bin/stamusctl

    cd $PATH_NDR
    stamusctl compose init suricata.interfaces=tzsp0
    stamusctl config set suricata.interfaces=tzsp0
    stamusctl compose up -d

    echo "--- Clear NDR INSTALL COMPLETED ---"
    print_summary
}

# Bootstrap the SSLproxy CA only on a fresh install. Never rotate an existing CA.
provision_sslproxy_certificates() (
    local cert_dir="$PATH_GIT_MIKROCATA/icapsuricata/sslproxy/cert_cache"
    local name existing=0 stage complete=0
    local -a required=(utmca.key utmca.crt leaf.key) published=()

    if [[ ! -d "$cert_dir" ]]; then
        echo "ERROR: SSLproxy certificate directory is missing: $cert_dir" >&2
        return 1
    fi

    # Serialize installer provisioning without creating a lock file in the repo.
    exec 9<"$cert_dir" || return 1
    if ! flock -n 9; then
        echo "ERROR: SSLproxy certificate provisioning is already running." >&2
        return 1
    fi

    for name in "${required[@]}"; do
        if [[ -e "$cert_dir/$name" || -L "$cert_dir/$name" ]]; then
            if [[ ! -f "$cert_dir/$name" || ! -s "$cert_dir/$name" ]]; then
                echo "ERROR: Invalid or empty SSLproxy certificate file: $cert_dir/$name" >&2
                return 1
            fi
            existing=$((existing + 1))
        fi
    done

    if (( existing == ${#required[@]} )); then
        echo "Using existing SSLproxy certificates."
        return 0
    fi
    if (( existing != 0 )); then
        echo "ERROR: Incomplete SSLproxy certificate set. Restore the missing files; existing CA was not changed." >&2
        return 1
    fi

    if [[ ! -f "$cert_dir/create.sh" || ! -f "$cert_dir/ca.cnf" ]] ||
       ! command -v openssl >/dev/null; then
        echo "ERROR: SSLproxy certificate generation requires create.sh, ca.cnf and openssl." >&2
        return 1
    fi

    # create.sh writes relative filenames and unconditionally overwrites them.
    # Run it in a private staging directory with its existing CA configuration.
    umask 077
    stage=$(mktemp -d "$cert_dir/.cert-stage.XXXXXX") || return 1
    cleanup_sslproxy_certificates() {
        if (( ! complete )); then
            for name in "${published[@]}"; do
                if [[ "$cert_dir/$name" -ef "$stage/$name" ]]; then
                    rm -f -- "$cert_dir/$name"
                fi
            done
        fi
        rm -rf -- "$stage"
    }
    trap cleanup_sslproxy_certificates EXIT
    trap 'exit 1' HUP INT TERM

    echo "Generating SSLproxy certificates for fresh installation..."
    if ! cp -- "$cert_dir/ca.cnf" "$stage/ca.cnf" ||
       ! (cd "$stage" && bash -e "$cert_dir/create.sh"); then
        echo "ERROR: SSLproxy certificate generation failed." >&2
        return 1
    fi

    for name in "${required[@]}"; do
        if [[ ! -f "$stage/$name" || ! -s "$stage/$name" || -L "$stage/$name" ]]; then
            echo "ERROR: Certificate generator did not produce $name." >&2
            return 1
        fi
    done
    local ca_pub key_pub
    if ! ca_pub=$(openssl x509 -in "$stage/utmca.crt" -noout -pubkey) ||
       ! key_pub=$(openssl pkey -in "$stage/utmca.key" -pubout) ||
       [[ "$ca_pub" != "$key_pub" ]] ||
       ! openssl pkey -in "$stage/leaf.key" -noout; then
        echo "ERROR: Generated SSLproxy certificates or keys failed validation." >&2
        return 1
    fi
    chmod 0600 "$stage/utmca.key" "$stage/leaf.key" || return 1
    chmod 0644 "$stage/utmca.crt" || return 1

    # Publish without overwriting an existing file, even if it appeared during generation.
    for name in "${required[@]}"; do
        if ! ln -T -- "$stage/$name" "$cert_dir/$name"; then
            echo "ERROR: Could not publish $name; existing files were not overwritten." >&2
            return 1
        fi
        published+=("$name")
    done
    complete=1
    echo "SSLproxy certificate generation completed. Trust the new CA on inspection clients."
)

run_docker_containers() {
    local install_suricata=$1
    local install_sslproxy=$2
    local use_ramdisk=$3
	local install_dnsproxy=$4
    local install_clamav=${5:-n}

    echo "--- Managing Docker containers ---"

    PATH_GIT_MIKROCATA=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
    SURICATA_COMPOSE="${PATH_GIT_MIKROCATA}/suricata/docker-compose.yml"
    ICAPSURICATA_COMPOSE="${PATH_GIT_MIKROCATA}/icapsuricata/docker-compose.yml"
    SSLPROXY_COMPOSE="${PATH_GIT_MIKROCATA}/icapsuricata/sslproxy/docker-compose.yaml"
	DNSPROXY_COMPOSE="${PATH_GIT_MIKROCATA}/dnsmasq/docker-compose.yml"


    # Handle Suricata Container
    if [[ "$install_suricata" =~ ^[Yy]$ ]]; then
        if [ -f "$SURICATA_COMPOSE" ]; then

            # Dynamically modify docker-compose.yml for RAM Disk selection
            if [[ "$use_ramdisk" =~ ^[Yy]$ ]]; then
                echo "--> Enabling /mnt/ramdisk volume mapping in docker-compose.yml..."
                sed -i 's|.*\/mnt\/ramdisk:\/var\/log\/suricata\/eve.*|      - /mnt/ramdisk:/var/log/suricata/eve|g' "$SURICATA_COMPOSE"
            else
                echo "--> Disabling /mnt/ramdisk volume mapping in docker-compose.yml..."
                sed -i 's|.*\/mnt\/ramdisk:\/var\/log\/suricata\/eve.*|      # - /mnt/ramdisk:/var/log/suricata/eve|g' "$SURICATA_COMPOSE"
            fi

            echo "Starting Suricata container..."
            docker compose -f "$SURICATA_COMPOSE" up -d || return 1
            docker compose -f "$ICAPSURICATA_COMPOSE" up -d || return 1


            # Update the variable assignment in alerts and alertsdetail
                        if [ -f "${PATH_GIT_MIKROCATA}/suricata/alerts" ]; then
                sed -i "s|^wd=.*|wd=\"${PATH_GIT_MIKROCATA}\"|" "${PATH_GIT_MIKROCATA}/suricata/alerts"
            fi
            if [ -f "${PATH_GIT_MIKROCATA}/suricata/alertsdetail" ]; then
                sed -i "s|^wd=.*|wd=\"${PATH_GIT_MIKROCATA}\"|" "${PATH_GIT_MIKROCATA}/suricata/alertsdetail"
            fi

        else
            echo "ERROR: Suricata docker-compose file not found at $SURICATA_COMPOSE." >&2
            return 1
        fi
    else
        echo "Skipping Suricata container installation."
    fi

    # Handle SSLProxy Container
    if [[ "$install_sslproxy" =~ ^[Yy]$ ]]; then
        if [ -f "$SSLPROXY_COMPOSE" ]; then
            provision_sslproxy_certificates || return 1
            echo "Starting SSLProxy container..."
            if ! docker compose -f "$SSLPROXY_COMPOSE" up -d --wait --wait-timeout 120; then
                echo "ERROR: SSLproxy did not start; antivirus configuration was not changed." >&2
                return 1
            fi
            if [[ "$install_clamav" =~ ^[Yy]$ ]]; then
                if ! bash "${PATH_GIT_MIKROCATA}/icapclamav/manage.sh" install; then
                    echo "ERROR: ICAPClamAV setup failed. Inspect its logs and SSLproxy configuration." >&2
                    return 1
                fi
            else
                if ! bash "${PATH_GIT_MIKROCATA}/icapclamav/manage.sh" disable; then
                    echo "ERROR: Could not disable ICAPClamAV inspection safely." >&2
                    return 1
                fi
            fi
        else
            echo "Warning: SSLProxy docker-compose file not found at $SSLPROXY_COMPOSE."
        fi
    else
        echo "Skipping SSLProxy container installation."
    fi
	   
    #Handle DNSPROXY Container
    if [[ "$install_dnsproxy" =~ ^[Yy]$ ]]; then
        if [ -f "$DNSPROXY_COMPOSE" ]; then
            echo "Starting DNSPROXY container..."
            docker compose -f "$DNSPROXY_COMPOSE" up -d
        else
            echo "Warning: DNSProxy docker-compose file not found at $DNSPROXY_COMPOSE."
        fi
    else
        echo "Skipping DNSProxy container installation."
    fi
}

setup_fstab_and_mount() {
    echo "--- Configuring fstab and mounting ramdisk ---"

    if [[ "$REPLY_RAMDISK" =~ ^[Yy]$ ]]; then
        FSTAB_LINE="tmpfs   /mnt/ramdisk   tmpfs   rw,nosuid,nodev,noexec,size=200M,uid=1000,gid=1000,mode=0755   0   0"

        mkdir -p /mnt/ramdisk
        if ! grep -qs '/mnt/ramdisk' /etc/fstab; then
            echo "$FSTAB_LINE" >> /etc/fstab
        fi
        mount -a
        echo "--> /mnt/ramdisk mounted successfully."
    else
        echo "--> RAM Disk disabled by user. Skipping."
    fi
}

remove_fstab_and_mount() {
    echo "--- Removing ramdisk from fstab ---"
    fuser -kmv /mnt/ramdisk/
    umount /mnt/ramdisk 2>/dev/null || true
    sed -i '\|/mnt/ramdisk|d' /etc/fstab
}

setup_cron_and_logrotate() {
    echo "--- Configuring logrotate and cron jobs ---"
    PATH_GIT_MIKROCATA=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )

    CRON_RULE="0 22 * * * bash $PATH_GIT_MIKROCATA/suricata/rules-data/downloadv2.sh"
    CRON_ROTATE="*/5 * * * * /usr/sbin/logrotate /etc/logrotate.d/suricata-eve >/dev/null 2>&1"

    if [[ "$REPLY_RAMDISK" =~ ^[Yy]$ ]]; then
        # Copy logrotate config for RAM Disk usage
        if [ -f "$PATH_GIT_MIKROCATA/suricata/suricata-eve" ]; then
            cp "$PATH_GIT_MIKROCATA/suricata/suricata-eve" /etc/logrotate.d/suricata-eve
            chmod 644 /etc/logrotate.d/suricata-eve
        fi

        # Append both rule update and logrotate to crontab
        ( crontab -l 2>/dev/null | grep -v 'downloadv2.sh' | grep -v 'suricata-eve' ; echo "$CRON_RULE" ; echo "$CRON_ROTATE" ) | crontab -
    else
        # Skip logrotate copy, only append rule update to crontab
        ( crontab -l 2>/dev/null | grep -v 'downloadv2.sh' | grep -v 'suricata-eve' ; echo "$CRON_RULE" ) | crontab -
    fi
}

remove_cron_and_logrotate() {
    echo "--- Removing logrotate and cron jobs ---"
    rm -f /etc/logrotate.d/suricata-eve
    ( crontab -l 2>/dev/null | grep -v 'downloadv2.sh' | grep -v 'suricata-eve' ) | crontab -
}

start_initial_ruleset_download() {
    local rules_dir="$PATH_GIT_MIKROCATA/suricata/rules-data"
    local unit="mikrocata-initial-ruleset"
    if systemctl is-active --quiet "$unit.service"; then
        echo "Initial ruleset provisioning is already running."
        return 0
    fi
    systemctl reset-failed "$unit.service" 2>/dev/null || true
    if systemd-run --unit="$unit" --property=Type=exec \
        --property="WorkingDirectory=$rules_dir" /bin/bash "$rules_dir/downloadv2.sh"; then
        echo "Initial ruleset download and apply started in the background."
        echo "Follow progress: journalctl -u $unit.service -f"
        echo "Inspection rules are not confirmed active until provisioning and reload complete."
    else
        echo "ERROR: Initial ruleset job could not be started. Retry with: bash $rules_dir/downloadv2.sh" >&2
        return 1
    fi
}

install_mikrocata_suricata() {
    echo "--- Mikrocata Services + Suricata Setup ---"

    # Prompt user for container options
    read -p "Do you want to install and start the Docker Suricata container? [y/N]: " -n 1 -r REPLY_SURICATA
    echo
    read -p "Do you want to save the suricata eve.json to ramdisk (saves sd/ssd write cycles and has faster response) [y/N]: " -n 1 -r REPLY_RAMDISK
    echo
    read -p "Do you want to install and start the SSLProxy container? [y/N]: " -n 1 -r REPLY_SSLPROXY
    echo
    REPLY_CLAMAV=n
    if [[ "$REPLY_SSLPROXY" =~ ^[Yy]$ ]]; then
        read -p "Do you want to install ICAPClamAV antivirus protection (beta)? [y/N]: " -n 1 -r REPLY_CLAMAV
        echo
    fi
    read -p "Do you want to install and start the DNSProxy container? Usefull for blocking ECH queries [y/N]: " -n 1 -r REPLY_DNSPROXY
    echo

    HOW_MANY_MIKROTIK=1
    setup_fstab_and_mount
    install_dependencies
    install_base_components


    PATH_GIT_MIKROCATA=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
    if [[ "$REPLY_SURICATA" =~ ^[Yy]$ ]]; then
        bash "$PATH_GIT_MIKROCATA/suricata/rules-data/configure-urlhaus.sh" || return 1
    fi
    # Define target path based on user choice
    if [[ "$REPLY_RAMDISK" =~ ^[Yy]$ ]]; then
        LOG_PATH="/mnt/ramdisk/"
    else
        LOG_PATH="${PATH_GIT_MIKROCATA}/suricata/suricata-logs/"
    fi

    # Update path in the mikrocata Python script(s)
    # Loop manually using standard bounds (0 to HOW_MANY_MIKROTIK - 1)

    num=0
    while [ $num -le $HOW_MANY_MIKROTIK ]; do
        if [ -f "/usr/local/bin/mikrocataTZSP$num.py" ]; then
            sed -i "/NDR_SURICATA_LOG_PATH=/c\NDR_SURICATA_LOG_PATH=\"$LOG_PATH\"" "/usr/local/bin/mikrocataTZSP$num.py"
        fi
        num=$(( num + 1 ))
    done

    # Pass user choices to container runner
    if ! run_docker_containers "$REPLY_SURICATA" "$REPLY_SSLPROXY" "$REPLY_RAMDISK" "$REPLY_DNSPROXY" "$REPLY_CLAMAV"; then
        echo "ERROR: Container setup incomplete; review the preceding messages." >&2
        return 1
    fi

    if [[ "$REPLY_SURICATA" =~ ^[Yy]$ ]]; then
        setup_cron_and_logrotate || return 1
        start_initial_ruleset_download || return 1
    fi
    print_summary
}

uninstall() {
    PATH_GIT_MIKROCATA=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
    echo "--- Uninstalling all components ---"
    read -p "Are you sure you want to uninstall all components? [y/N] " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi

    # Stop initial provisioning before removing its engines or files.
    if systemctl is-active --quiet mikrocata-initial-ruleset.service; then
        systemctl stop mikrocata-initial-ruleset.service || return 1
    fi

    # Clear NDR uninstall (SELKS is no longer supported)
    echo "This will uninstall Clear NDR."
    uninstall_choice=2

    # Detect interfaces (common step)
    echo "--- Detecting number of configured interfaces ---"
    HOW_MANY_MIKROTIK=$(ls /etc/systemd/network/tzsp*.netdev 2>/dev/null | wc -l)
    if [ "$HOW_MANY_MIKROTIK" -eq 0 ]; then
        echo "No configured interfaces found. Nothing to do for interfaces and services."
    else
        echo "Found $HOW_MANY_MIKROTIK interfaces."
        HOW_MANY_MIKROTIK_LOOPS=$(( $HOW_MANY_MIKROTIK - 1 ))

        # Stop and disable services
        port=37008
        num=0
        while [ $num -le $HOW_MANY_MIKROTIK_LOOPS ]; do
            echo "--- Stopping and disabling services for interface tzsp$num ---"
            systemctl disable --now mikrocataTZSP$num.service
            systemctl disable --now TZSPreplay$port@tzsp$num.service
            num=$(( $num + 1 ))
            port=$(( $port + 1 ))
        done

        # Remove files
        echo "--- Removing system files ---"
        num=0
        port=37008
        while [ $num -le $HOW_MANY_MIKROTIK_LOOPS ]; do
            rm -f /usr/local/bin/mikrocataTZSP$num.py
            rm -f /etc/systemd/system/mikrocataTZSP$num.service
            rm -f /etc/systemd/system/TZSPreplay$port@.service
            rm -f /etc/systemd/network/tzsp$num.netdev
            rm -f /etc/systemd/network/tzsp$num.network
            num=$(( $num + 1 ))
            port=$(( $port + 1 ))
        done
    fi

    rm -rf /var/lib/mikrocata

    # Uninstall Clear NDR with path validation
    while true; do
        read -e -p "Enter the installation path for Clear NDR that was used: " -i "/root/NDR" PATH_NDR
        if [[ -n "$PATH_NDR" && "$PATH_NDR" =~ ^[a-zA-Z0-9/_.-]+$ ]]; then
            break
        else
            echo "Error: Please enter a valid path (no spaces or special characters except /, -, ., _)"
        fi
    done
    if [ -d "$PATH_NDR" ]; then
        echo "--- Removing Clear NDR from $PATH_NDR ---"
        cd $PATH_NDR
        stamusctl compose down
        cd ..
        rm -rf $PATH_NDR
    else
        echo "--- Clear NDR directory not found at $PATH_NDR, skipping ---"
    fi

    if [ -f "/usr/local/bin/stamusctl" ]; then
        rm -f /usr/local/bin/stamusctl
    fi

    # Remove common downloaded tools
    echo "--- Removing downloaded tools ---"
    rm -rf /opt/tzsp2pcap-master
    rm -f /opt/master.zip
    rm -rf /opt/tcpreplay-4.6.4
    rm -f /opt/tcpreplay-4.6.4.tar.gz

    # Reload systemd
    echo "--- Reloading systemd ---"
    systemctl daemon-reload
    systemctl restart systemd-networkd
    docker compose -f $PATH_GIT_MIKROCATA/suricata/docker-compose.yml down
    docker compose -f $PATH_GIT_MIKROCATA/icapsuricata/docker-compose.yml down
    if docker compose -f "$PATH_GIT_MIKROCATA/icapsuricata/sslproxy/docker-compose.yaml" down; then
        if [ -f "$PATH_GIT_MIKROCATA/icapclamav/compose.yaml" ]; then
            # Retain downloaded signatures and local configuration.
            docker compose -f "$PATH_GIT_MIKROCATA/icapclamav/compose.yaml" down || return 1
        fi
    else
        echo "ERROR: SSLproxy could not be stopped; leaving ICAPClamAV running." >&2
        return 1
    fi
	docker compose -f $PATH_GIT_MIKROCATA/dnsmasq/docker-compose.yml down
    remove_cron_and_logrotate
    remove_fstab_and_mount

    echo "--- UNINSTALL COMPLETED ---"
}

print_summary() {
    echo "--- "
    echo "--- "
    echo "#################################################################"
    echo "---            POST-INSTALLATION CONFIGURATION                ---"
    echo "#################################################################"
    echo ""

    port=37008
    num=0
    # This variable is expected to be decremented by install_base_components
    while [ $num -le $HOW_MANY_MIKROTIK ]
    do
        echo "--- MIKROTIK $num CONFIGURATION ---"
        echo "1. EDIT THE PYTHON SCRIPT:"
        echo "   - File: /usr/local/bin/mikrocataTZSP$num.py"
        echo "   - Set your Mikrotik IP, Username, and Password."
        echo "   - Set your Telegram Bot Token and Chat ID."
        echo ""
        echo "2. RESTART THE MIKROCATA SERVICE:"
        echo "   systemctl restart mikrocataTZSP$num.service"
        echo ""
        echo "3. CHECK SERVICE STATUS:"
        echo "   - Mikrocata: systemctl status mikrocataTZSP$num.service"
        echo "   - Interface: systemctl status TZSPreplay$port@tzsp$num.service"
        echo ""
        echo "-----------------------------------------------------------------"
        num=$(( $num + 1 ))
        port=$(( $port + 1 ))
    done

    echo "--- MIKROTIK ROUTER CONFIGURATION ---"
    echo "Remember to configure the following on your Mikrotik router:"
    echo "1. Enable the Sniffer to stream traffic to this server's IP on the correct port."
    echo "2. Add the Firewall rules to block IPs found by Suricata."
    echo "3. Enable the API service and create a user for Mikrocata."
    if [[ "$REPLY_SURICATA" =~ ^[Yy]$ ]]; then
        echo "4. Monitor initial ruleset provisioning: journalctl -u mikrocata-initial-ruleset.service -f"
        echo "   To configure or rotate the URLhaus key: bash $PATH_GIT_MIKROCATA/suricata/rules-data/configure-urlhaus.sh"
    fi
	echo "5. If you installed DNSproxy, configure the /dnsmasq/dnsmasq.conf for ipv6 as well and make nat rule 53 to 3153 to the container host."
	echo "DNS proxy is usefull for ECH blocking. It is usefull for avoiding issues with SSL proxy"
    echo "(See README.md for the exact commands)"
    echo ""
    echo "#################################################################"
    echo ""
}

# --- Main Menu ---
while true; do
    clear
    echo "========================================"
    echo "   Mikrocata Clear NDR Installer"
    echo "========================================"
    echo "1. Install Clear NDR"
    echo "   (A free, open-source NDR solution.)"
    echo "   NOTE: SELKS repository has been removed by Stamus Networks."
    echo "   Only Clear NDR is now supported."
    echo ""
    echo "2. Install Mikrocata Services + Suricata"
    echo ""
    echo "3. Uninstall"
    echo "4. Exit"
    echo "========================================"
    read -p "Enter your choice [1-3]: " choice

    case $choice in
        1)
            install_clear_ndr
            break
            ;;

        2)
            install_mikrocata_suricata || exit 1
            break
            ;;
        3)
            uninstall
            break
            ;;
        4)
            exit 0
            ;;
        *)
            echo "Error: Please enter a number between 1 and 3"
            sleep 2
            ;;
    esac
done


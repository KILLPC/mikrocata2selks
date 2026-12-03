FROM debian:trixie-slim
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
 && chmod +x /usr/sbin/policy-rc.d \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates clamav-daemon clamav-freshclam clamdscan c-icap libc-icap-mod-virus-scan \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o clamav -g clamav -m 0750 /var/lib/clamav \
 && test -f /etc/c-icap/c-icap.magic \
 && command -v c-icap-client \
 && command -v clamd
COPY start.sh /usr/local/bin/icapclamav-start
RUN chmod 0755 /usr/local/bin/icapclamav-start
COPY c-icap-extra.magic /tmp/c-icap-extra.magic
RUN set -eu; \
    for type in JPEG2000 TIFF; do \
        if ! grep -q ":${type}:" /etc/c-icap/c-icap.magic; then \
            printf '\n' >> /etc/c-icap/c-icap.magic; \
            grep ":${type}:" /tmp/c-icap-extra.magic >> /etc/c-icap/c-icap.magic; \
        fi; \
    done; \
    rm /tmp/c-icap-extra.magic
USER clamav
ENTRYPOINT ["/usr/local/bin/icapclamav-start"]

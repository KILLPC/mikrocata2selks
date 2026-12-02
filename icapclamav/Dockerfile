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
USER clamav
ENTRYPOINT ["/usr/local/bin/icapclamav-start"]

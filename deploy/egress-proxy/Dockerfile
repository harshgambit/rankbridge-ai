FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends squid dnsmasq libcap2-bin ca-certificates netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

COPY squid.conf /etc/squid/squid.conf
COPY dnsmasq.conf /etc/dnsmasq.d/rankbridge.conf
COPY entrypoint.sh /usr/local/bin/rankbridge-egress-entrypoint

RUN chmod 0755 /usr/local/bin/rankbridge-egress-entrypoint \
    && setcap cap_net_bind_service=+ep /usr/sbin/dnsmasq \
    && squid -k parse -f /etc/squid/squid.conf

USER proxy

EXPOSE 3128 53/udp

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD nc -z 127.0.0.1 3128

ENTRYPOINT ["/usr/local/bin/rankbridge-egress-entrypoint"]

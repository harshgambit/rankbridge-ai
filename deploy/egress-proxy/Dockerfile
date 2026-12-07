FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends squid ca-certificates netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

COPY squid.conf /etc/squid/squid.conf

RUN squid -k parse -f /etc/squid/squid.conf

USER proxy

EXPOSE 3128

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD nc -z 127.0.0.1 3128

ENTRYPOINT ["squid", "-N", "-f", "/etc/squid/squid.conf"]

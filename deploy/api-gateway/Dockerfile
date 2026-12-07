FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nginx netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

COPY nginx.conf /etc/nginx/nginx.conf

RUN nginx -t -c /etc/nginx/nginx.conf

USER www-data

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
    CMD nc -z 127.0.0.1 8080

ENTRYPOINT ["nginx", "-g", "daemon off;"]

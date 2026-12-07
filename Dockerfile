FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RANKBRIDGE_HOST=0.0.0.0 \
    RANKBRIDGE_PORT=8000 \
    RANKBRIDGE_DATABASE_PATH=/data/rankbridge.sqlite3

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY rankbridge ./rankbridge
COPY scripts ./scripts

RUN python -m pip install --no-cache-dir ".[auth,mcp,cloud]" \
    && useradd --create-home --uid 10001 rankbridge \
    && mkdir -p /data \
    && chown -R rankbridge:rankbridge /app /data

USER rankbridge

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["rankbridge-api"]

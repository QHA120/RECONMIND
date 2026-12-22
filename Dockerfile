FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RECONMIND_DB_PATH=/app/data/reconmind.sqlite3

WORKDIR /app

RUN useradd -r -m -s /usr/sbin/nologin reconmind

COPY pyproject.toml README.md ./
COPY backend ./backend
COPY web ./web

RUN pip install --no-cache-dir -e ".[gemini]" \
    && mkdir -p /app/data \
    && chown reconmind:reconmind /app/data \
    && chmod 700 /app/data

USER reconmind
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=3).read()"]

CMD ["uvicorn", "reconmind.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8765", "--no-server-header"]

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 RECONMIND_DB_PATH=/app/data/reconmind.sqlite3
WORKDIR /app
RUN useradd -r -m reconmind
COPY pyproject.toml README.md ./
COPY backend ./backend
COPY web ./web
RUN pip install --no-cache-dir -e ".[cloud,gemini]" && mkdir -p /app/data && chown -R reconmind:reconmind /app
USER reconmind
EXPOSE 8765
CMD ["uvicorn","reconmind.api:create_app","--factory","--host","0.0.0.0","--port","8765","--proxy-headers"]

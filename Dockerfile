FROM python:3.13-slim AS demo
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt requirements-web.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY threat_stream ./threat_stream
RUN python -m threat_stream demo --output /demo \
    && python -c "import sqlite3; db = sqlite3.connect('/demo/demo.sqlite'); db.execute('PRAGMA journal_mode=DELETE').fetchone(); db.close()"

FROM python:3.13-slim AS dashboard
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    THREAT_STREAM_DB=/demo/demo.sqlite PORT=8080
COPY requirements-web.txt .
RUN pip install --no-cache-dir -r requirements-web.txt
COPY threat_stream/__init__.py threat_stream/storage.py ./threat_stream/
COPY threat_stream/web ./threat_stream/web
COPY --from=demo --chown=65532:65532 /demo/demo.sqlite /demo/demo.sqlite
USER 65532:65532
EXPOSE 8080
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT} --workers 2 --access-logfile - 'threat_stream.web.app:create_app()'"]

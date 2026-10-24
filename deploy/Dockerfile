# Combined web image: company portal at / and the DPDPA Sentinel engine at /engine/ on one port.
#   docker build -f deploy/Dockerfile -t dpdpa-company .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SENTINEL_DB=/data/sentinel.db SENTINEL_MODEL_PATH=/data/model.json \
    SHOP_DB=/data/shop.db SHOP_LOG_FILE=/data/shopeasy.log \
    SENTINEL_SIMULATE=1 SENTINEL_RETENTION_DAYS=7

WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/sentinel ./backend/sentinel
COPY backend/config ./backend/config
COPY backend/offline ./backend/offline
COPY frontend ./frontend
COPY company/shopeasy ./company/shopeasy
COPY company/static ./company/static
COPY deploy/gateway.py ./deploy/gateway.py

RUN useradd --system --uid 10001 app && mkdir /data && chown app /data
USER app
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/healthz'%(os.environ.get('PORT') or '8000'),timeout=2)"

CMD ["python", "deploy/gateway.py"]

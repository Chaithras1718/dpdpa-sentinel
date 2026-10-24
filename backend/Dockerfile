# Build from the repository root so the image can include the frontend:
#   docker build -f backend/Dockerfile -t dpdpa-sentinel .
FROM python:3.12-slim

# PORT is injected by Render/Heroku-style platforms; locally the app falls back to 8000.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SENTINEL_HOST=0.0.0.0 SENTINEL_DB=/data/sentinel.db SENTINEL_MODEL_PATH=/data/model.json \
    SENTINEL_FRONTEND_DIR=/app/frontend

WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/sentinel ./sentinel
COPY backend/config ./config
COPY backend/offline ./offline
COPY frontend ./frontend

RUN useradd --system --uid 10001 sentinel && mkdir /data && chown sentinel /data
USER sentinel
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/healthz'%(os.environ.get('PORT') or '8000'),timeout=2)"

CMD ["python", "-m", "sentinel"]

FROM node:22-alpine AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-alpine AS app
RUN apk add --no-cache docker-cli git
WORKDIR /app
COPY backend/requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
RUN addgroup -g 10001 center && adduser -D -u 10001 -G center center && mkdir /data /rpc && chown center:center /data /rpc
COPY backend/center ./center
COPY sdk ./sdk
COPY --from=web /web/dist ./frontend
ENV CENTER_SDK_DIR=/app/sdk CENTER_DATA=/data CENTER_FRONTEND=/app/frontend PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2)"
CMD ["uvicorn", "center.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--ws-max-size", "1048576"]

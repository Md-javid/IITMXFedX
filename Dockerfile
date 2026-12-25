# syntax=docker/dockerfile:1
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    OUTPUT_DIR=/data/runs INCIDENT_STATE_DIR=/data/state INCIDENT_BUNDLE_ROOT=/app/sandbox_scenarios

WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin incident \
 && mkdir -p /data/runs /data/state && chown -R incident /data

COPY config ./config
COPY sandbox_scenarios ./sandbox_scenarios
COPY src ./src

USER 10001
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

ENTRYPOINT ["python", "-m", "src.main"]
CMD ["--serve", "--host", "0.0.0.0", "--port", "8080"]

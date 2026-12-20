FROM node:24-bookworm-slim@sha256:b8ef318092bacd1c39b6c63bd42e4b517f26858d5103f88c9f91bd05a5c7745a AS console
WORKDIR /build
COPY web/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.12-slim-bookworm@sha256:77ef0923e54ba27cd858ab39addb22d0e6cddb22165b8618429c9065dbf3fe68
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PANOPTIC_DATA=/data
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt \
    && groupadd --gid 10001 panoptic \
    && useradd --uid 10001 --gid panoptic --no-create-home --shell /usr/sbin/nologin panoptic \
    && install -d -m 0700 -o panoptic -g panoptic /data
RUN --mount=type=bind,source=.,target=/source \
    --mount=type=bind,from=console,source=/build/dist,target=/compiled \
    cp -R /source/server /source/docs . \
    && cp /source/scripts/snapshot.py . \
    && mkdir web && cp -R /compiled web/dist \
    && chmod -R a+rX server docs web snapshot.py
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request as h; h.build_opener(h.ProxyHandler({})).open('http://127.0.0.1:8000/api/v1/health',timeout=3).close()"]
CMD ["uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers", "--no-access-log"]

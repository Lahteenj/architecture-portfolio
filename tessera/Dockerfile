# ---- build ----
FROM python:3.12-slim AS build
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

# ---- runtime: non-root, read-only root filesystem (set in compose), no shell tools needed ----
FROM python:3.12-slim
COPY --from=build /install /usr/local
RUN useradd --uid 10002 --create-home tessera && mkdir -p /config /data /intel && chown tessera /config /data /intel
USER tessera
ENV TESSERA_LOGS_DIR=/logs TESSERA_PANOS_DIR=/panos TESSERA_CONFIG_DIR=/config TESSERA_DATA_DIR=/data \
    PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:8080/api/health', headers={'Host': 'localhost:8088'}), timeout=4)"
ENTRYPOINT ["tessera"]

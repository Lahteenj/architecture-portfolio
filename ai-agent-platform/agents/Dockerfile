# ---- build ----
FROM python:3.12-slim AS build
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

# ---- runtime ----
FROM python:3.12-slim
COPY --from=build /install /usr/local
# Unprivileged user; data is mounted read-only at /data
RUN useradd --uid 10001 --create-home mcp && mkdir -p /data && chown mcp /data
USER mcp
ENV JARI_MCP_ALLOWED_DIRS=/data \
    JARI_MCP_FINANCE_DIR=/data/finance \
    OLLAMA_URL=http://ollama:11434 \
    PYTHONUNBUFFERED=1
ENTRYPOINT ["jari-mcp"]

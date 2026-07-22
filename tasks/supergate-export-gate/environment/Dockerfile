FROM public.ecr.aws/docker/library/node:22-bookworm-slim@sha256:f3a68cf41a855d227d1b0ab832bed9749469ef38cf4f58182fb8c893bc462383

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-pip tmux asciinema curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# DuckDB command-line shell. The worker drives it to reduce the audit-log corpus;
# it is baked into the image so nothing is fetched from the network at run time.
ARG DUCKDB_VERSION=v1.1.3
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) asset="duckdb_cli-linux-amd64.zip" ;; \
      arm64) asset="duckdb_cli-linux-arm64.zip" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/duckdb/duckdb/releases/download/${DUCKDB_VERSION}/${asset}" -o /tmp/duckdb.zip; \
    unzip -o /tmp/duckdb.zip -d /usr/local/bin; \
    rm /tmp/duckdb.zip; \
    chmod +x /usr/local/bin/duckdb; \
    duckdb --version

WORKDIR /app

# Verifier tooling (pytest, pytest-json-ctrf) lives in a stable cache layer.
COPY requirements.lock /tmp/requirements.lock
RUN python3 -m pip install --break-system-packages --require-hashes --no-deps -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock

# Node dependencies (the TypeScript compiler and its type stubs) install from the
# lockfile before any source is copied so edits stay in the top layers.
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci

COPY app/ /app/

# Compile the worker once so it is runnable exactly as shipped.
RUN npm run build

RUN chmod +x /app/bin/supergate

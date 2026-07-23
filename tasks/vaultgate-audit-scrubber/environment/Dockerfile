FROM public.ecr.aws/docker/library/golang:1.22-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GOTOOLCHAIN=local \
    GOFLAGS=-mod=mod \
    GOPROXY=off \
    GO111MODULE=on \
    CGO_ENABLED=0

# The Go toolchain is already in the base image. Add make and the verifier's
# Python. Everything installs at build time; nothing is fetched at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       make ca-certificates python3 python3-pip tmux asciinema \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Verifier tooling (pytest, pytest-json-ctrf) lives in a stable cache layer.
COPY requirements.lock /tmp/requirements.lock
RUN python3 -m pip install --break-system-packages --require-hashes --no-deps -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock

COPY app/ /app/

# The shipped tool compiles but scrubs incorrectly; the tests rebuild it with
# `make` after the agent's edits. The sample capture under /app/fixtures ships as
# static data. A pre-build here just warms the module/build cache.
RUN make -C /app >/dev/null 2>&1 || true

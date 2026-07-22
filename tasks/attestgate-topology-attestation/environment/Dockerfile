FROM public.ecr.aws/docker/library/golang:1.22-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GOTOOLCHAIN=local \
    GOFLAGS=-mod=mod \
    GOPROXY=off \
    GO111MODULE=on \
    CGO_ENABLED=0

# The Go toolchain is already in the base image. Add the CLI tools the verifier drives
# (openssl for Ed25519 key generation, signing, and verification) and the verifier's
# Python. Everything installs at build time; nothing is fetched at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       make openssl ca-certificates coreutils findutils python3 python3-pip tmux asciinema \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Verifier tooling (pytest, pytest-json-ctrf) lives in a stable cache layer.
COPY requirements.lock /tmp/requirements.lock
RUN python3 -m pip install --break-system-packages --require-hashes --no-deps -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock

COPY app/ /app/

# The shipped sources are mid-repair and produce the wrong report; the tests build the
# tool with `make`. Only the sample fixture (topology, probes, key ring, and per-edge
# signatures) is constructed at image build time.
RUN chmod +x /app/tools/build-sample.sh \
    && /app/tools/build-sample.sh

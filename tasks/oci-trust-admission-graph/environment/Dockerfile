FROM public.ecr.aws/docker/library/node:20-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Node is in the base image. Add Graphviz (the `dot` renderer the verifier drives over the
# worker's trust graph), make, and the verifier's Python. Everything installs at build
# time; nothing is fetched at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       make graphviz ca-certificates coreutils findutils \
       python3 python3-pip tmux asciinema \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Verifier tooling (pytest, pytest-json-ctrf) lives in a stable cache layer.
COPY requirements.lock /tmp/requirements.lock
RUN python3 -m pip install --break-system-packages --require-hashes --no-deps -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock

COPY app/ /app/

# The shipped sources are mid-repair and produce the wrong decision and an incomplete
# graph; the tests check the tree with `make` and then drive `node /app/bin/oci-trust.js`.
# Only the mirrored corpus and key ring are constructed at image build time, by a generator
# independent of the worker.
RUN node /app/tools/build-corpus.js

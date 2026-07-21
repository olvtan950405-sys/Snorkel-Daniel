FROM public.ecr.aws/docker/library/debian:bookworm-slim@sha256:4724b8cc51e33e398f0e2e15e18d5ec2851ff0c2280647e1310bc1642182655d

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Lua runtime plus the tools the service drives (git for the model remote,
# git-lfs/openssl/coreutils for artifact and signature checks) and the verifier's
# Python. Everything is installed at build time; nothing is fetched at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       lua5.4 lua-socket \
       git git-lfs openssl ca-certificates coreutils findutils \
       python3 python3-pip tmux asciinema \
    && rm -rf /var/lib/apt/lists/*

# Bare repositories built at image time are root-owned; let any user read them so
# the agent can drive the service without git ownership warnings.
RUN git config --system --add safe.directory '*'

WORKDIR /app

# Verifier tooling (pytest, pytest-json-ctrf) lives in a stable cache layer.
COPY requirements.lock /tmp/requirements.lock
RUN python3 -m pip install --break-system-packages --require-hashes --no-deps -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock

COPY app/ /app/

# Fail the build early if the Lua socket module is not available for lua5.4.
RUN lua5.4 -e 'require("socket")'

RUN chmod +x /app/bin/verifyd /app/tools/build-sample.sh

# Construct the shipped default fixture: maintainer public key, the upstream
# model remote, the LFS object store, and a signed sample bundle.
RUN /app/tools/build-sample.sh

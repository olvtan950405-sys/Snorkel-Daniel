FROM public.ecr.aws/docker/library/gcc:13-bookworm@sha256:930f2ebe239275fa67226654cb79273ea34eee672ae61c8a39f689c37fb7ac5c

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The C toolchain and make are already in the base image. Add the CLI tools the
# verifier drives (openssl, coreutils' sha256sum, findutils' find are in the base)
# and the verifier's Python. Everything installs at build time; nothing is fetched
# at runtime.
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

# The shipped sources are mid-rebase and do not compile yet; the tests build the
# tool with `make`. Only the sample fixture (keys, device state, signed bundle) is
# constructed at image build time.
RUN chmod +x /app/tools/build-sample.sh \
    && /app/tools/build-sample.sh

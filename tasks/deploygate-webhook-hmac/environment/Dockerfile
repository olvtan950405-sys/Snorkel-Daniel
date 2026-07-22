FROM public.ecr.aws/docker/library/php:8.3-cli-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The PHP CLI is in the base image. Add the pdo_sqlite extension the tool uses for the key
# ring / policy / nonce ledger, plus make and the verifier's Python. Everything installs at
# build time; nothing is fetched at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       make libsqlite3-dev ca-certificates coreutils findutils \
       python3 python3-pip tmux asciinema \
    && { php -m | grep -qi '^pdo_sqlite$' || docker-php-ext-install pdo_sqlite; } \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Verifier tooling (pytest, pytest-json-ctrf) lives in a stable cache layer.
COPY requirements.lock /tmp/requirements.lock
RUN python3 -m pip install --break-system-packages --require-hashes --no-deps -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock

COPY app/ /app/

# The shipped sources are mid-repair and produce the wrong decision; the tests lint the
# tree with `make` and then drive `php /app/bin/deploygate.php`. Only the sample database
# and request are constructed at image build time, by a generator independent of the tool.
RUN php /app/tools/build-sample.php

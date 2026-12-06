# Copyright (C) 2026 Marco Mata and Sentinel console contributors
# SPDX-License-Identifier: AGPL-3.0-only
# Sentinel console: the sentinel scanner plus a small web console, in one image.
#
#   docker compose up --build      first build compiles the scanner (a few minutes)
#   open http://127.0.0.1:8088
#
# The scanner is built from source at a pinned commit, so the image is
# repeatable and nothing is downloaded when a scan runs. To build another
# version:  docker compose build --build-arg SENTINEL_REF=<commit or tag>

ARG SENTINEL_REPO=https://github.com/leifdavisson/cipher-sentinel.git
ARG SENTINEL_REF=afb7b575c640a88bc897bea82b4e3b5349f3a05c

# ---- stage 1: build the scanner -------------------------------------------
FROM docker.io/library/rust:1-slim-bookworm AS scanner
ARG SENTINEL_REPO
ARG SENTINEL_REF
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git init -q . \
 && git remote add origin "$SENTINEL_REPO" \
 && git fetch -q --depth 1 origin "$SENTINEL_REF" \
 && git checkout -q FETCH_HEAD
RUN cargo build --release --locked -p sentinel-cli --bin sentinel

# ---- stage 2: the console --------------------------------------------------
FROM docker.io/library/python:3.12-slim-bookworm
COPY --from=scanner /src/target/release/sentinel /usr/local/bin/sentinel
COPY --from=scanner /src/crates/sentinel-rules/data/ /opt/sentinel/rules/
COPY --from=scanner /src/LICENSE /opt/sentinel/LICENSE
COPY console.py help.json /opt/console/
COPY web/ /opt/console/web/

# Inside the container the console listens on all interfaces; compose.yaml
# publishes the port on 127.0.0.1 of the host only.
ENV CONSOLE_BIND=0.0.0.0 \
    CONSOLE_PORT=8088 \
    SENTINEL_BIN=/usr/local/bin/sentinel \
    SENTINEL_RULES_DIR=/opt/sentinel/rules

USER 65534:65534
EXPOSE 8088
ENTRYPOINT ["python3", "-I", "-B", "/opt/console/console.py"]

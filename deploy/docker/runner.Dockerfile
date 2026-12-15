# The image V-max Server runs each person's sandbox in (sandbox.driver = "docker").
# V-max plus git, ripgrep and common toolchains. Build your own on top of it for more tools:
#   FROM ghcr.io/nemakir92/vmax-runner:<version>
#   USER root
#   RUN apt-get update && apt-get install -y --no-install-recommends golang && rm -rf /var/lib/apt/lists/*
#   USER 1000:1000
# Built by the Release workflow from the release binaries (bin/<arch>/vmax).
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates git ripgrep curl less procps jq unzip xz-utils \
      python3 python3-pip python3-venv nodejs npm build-essential pkg-config \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1000 --create-home --home-dir /home/vmax --shell /bin/bash vmax \
 && mkdir -p /work /opt/vmax && chown vmax:vmax /work
ARG TARGETARCH
COPY bin/${TARGETARCH}/vmax /usr/local/bin/vmax
USER 1000:1000
WORKDIR /work
ENV HOME=/home/vmax LANG=C.UTF-8
CMD ["vmax", "serve", "--stdio"]

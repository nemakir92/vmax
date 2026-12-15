# V-max Server for `docker compose` (see compose.yaml and docs/docker.md). It starts sandboxes
# as sibling containers through the host's Docker socket.
# Built by the Release workflow from the release binaries (bin/<arch>/vmax).
FROM debian:bookworm-slim
ARG TARGETARCH
ARG DOCKER_CLI_VERSION=27.5.1
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && case "$TARGETARCH" in amd64) a=x86_64 ;; arm64) a=aarch64 ;; *) echo "unsupported $TARGETARCH" && exit 1 ;; esac \
 && curl -fsSL "https://download.docker.com/linux/static/stable/$a/docker-${DOCKER_CLI_VERSION}.tgz" \
    | tar -xz --strip-components=1 -C /usr/local/bin docker/docker \
 && docker --version
COPY bin/${TARGETARCH}/vmax /usr/local/bin/vmax
ENV VMAX_SERVER_DATA=/srv/vmax
HEALTHCHECK --interval=30s --timeout=5s CMD curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1
ENTRYPOINT ["vmax", "server"]
CMD ["start"]

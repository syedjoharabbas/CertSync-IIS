FROM rust:1-bookworm AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin certsyncmgr && cp target/release/certsyncmgr /certsyncmgr

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 openssh-client tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin certsync \
    && install -d -o certsync -g certsync -m 700 /data
COPY --from=build /certsyncmgr /usr/local/bin/certsyncmgr
LABEL org.opencontainers.image.title="CertSync Manager" \
      org.opencontainers.image.source="https://github.com/syedjoharabbas/CertSync-Manager" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV CERTSYNC_DATA=/data
USER certsync
VOLUME /data
EXPOSE 7443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["certsyncmgr", "health"]
ENTRYPOINT ["tini", "--", "certsyncmgr"]
CMD ["run"]

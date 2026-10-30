# Build context: this directory. The server fork (rustdesk-server-zt) is the named context `server`
# and the `zt` crate the named context `ztlib` (compose.yaml: additional_contexts).
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang pkg-config \
    && rm -rf /var/lib/apt/lists/*
COPY --from=ztlib . /src/rustdesk/libs/zt
COPY --from=server . /src/rustdesk-server-zt
WORKDIR /src/rustdesk-server-zt
ENV DATABASE_URL=sqlite:db_v2.sqlite3
RUN cargo build --release --features zero-trust --bin hbbs --bin hbbr

FROM smallstep/step-cli:0.30.2 AS step

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home zt \
    && mkdir /data /ticket /tls \
    && chown 1000:1000 /data /ticket /tls
COPY --from=step /usr/local/bin/step /usr/local/bin/step
COPY --from=build /src/rustdesk-server-zt/target/release/hbbs /usr/local/bin/hbbs
COPY --from=build /src/rustdesk-server-zt/target/release/hbbr /usr/local/bin/hbbr
COPY --chmod=755 entrypoint.sh /entrypoint.sh
USER 1000
WORKDIR /data
ENTRYPOINT ["/entrypoint.sh"]

# Build context: this directory. The `zt` crate comes in as the named context `ztlib`
# (compose.yaml: additional_contexts), because the path dependency lives at libs/zt.
FROM rust:1-bookworm AS build
WORKDIR /src/zt/server/policy-api
COPY --from=ztlib . /src/libs/zt
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked

FROM smallstep/step-cli:0.30.2 AS step

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home zt \
    && mkdir /data \
    && chown 1000:1000 /data
COPY --from=step /usr/local/bin/step /usr/local/bin/step
COPY --from=build /src/zt/server/policy-api/target/release/policy-api /usr/local/bin/policy-api
COPY --chmod=755 entrypoint.sh /entrypoint.sh
USER 1000
VOLUME /data
ENTRYPOINT ["/entrypoint.sh"]

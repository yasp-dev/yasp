# syntax=docker/dockerfile:1
# Builds static (musl) yasp and yasp-probe binaries and ships each in a distroless image.
#   docker build -f deploy/docker/Dockerfile --target yasp       -t yasp .
#   docker build -f deploy/docker/Dockerfile --target yasp-probe -t yasp-probe .
FROM rust:1.98-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# After COPY so the toolchain pinned in rust-toolchain.toml gets the target.
RUN rustup target add "$(uname -m)-unknown-linux-musl"
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    T="$(uname -m)-unknown-linux-musl" && \
    cargo build --locked --release --target "$T" -p yasp && \
    cargo build --locked --profile release-probe --target "$T" -p yasp-probe && \
    mkdir -p /out/data && cp "target/$T/release/yasp" "target/$T/release-probe/yasp-probe" /out/

FROM gcr.io/distroless/static-debian12:nonroot AS yasp
COPY --from=build /out/yasp /usr/local/bin/yasp
COPY --from=build --chown=65532:65532 /out/data /data
ENV YASP_LISTEN=0.0.0.0:8080 YASP_DATABASE__URL=sqlite:///data/yasp.db
VOLUME /data
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/usr/local/bin/yasp"]
CMD ["serve"]

FROM gcr.io/distroless/static-debian12:nonroot AS yasp-probe
COPY --from=build /out/yasp-probe /usr/local/bin/yasp-probe
COPY --from=build --chown=65532:65532 /out/data /data
ENV YASP_PROBE_DATA_DIR=/data
VOLUME /data
USER nonroot
ENTRYPOINT ["/usr/local/bin/yasp-probe"]

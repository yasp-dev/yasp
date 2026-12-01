# syntax=docker/dockerfile:1
# Builds static (musl) yasp, yasp-probe and yasp-theme binaries and ships yasp and yasp-probe
# each in a distroless image.
#   docker build -f deploy/docker/Dockerfile --target yasp       -t yasp .
#   docker build -f deploy/docker/Dockerfile --target yasp-probe -t yasp-probe .
#   docker build -f deploy/docker/Dockerfile --target yasp-saml  -t yasp:saml .
#   docker build -f deploy/docker/Dockerfile --target binaries -o dist .   # just the binaries
# The yasp-saml image adds SAML sign-in, which links libxmlsec1 and OpenSSL, so it is a
# dynamically linked binary on a slim Debian base instead of a static one on distroless.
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
    cargo build --locked --release --target "$T" -p yasp-theme && \
    mkdir -p /out/data && cp "target/$T/release/yasp" "target/$T/release-probe/yasp-probe" "target/$T/release/yasp-theme" /out/

# The bare static binaries, for the release downloads (`-o dist` writes them to a folder).
FROM scratch AS binaries
COPY --from=build /out/yasp /out/yasp-probe /out/yasp-theme /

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

FROM rust:1.98-bookworm AS build-saml
RUN apt-get update && apt-get install -y --no-install-recommends libxmlsec1-dev libxml2-dev libclang-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target-saml \
    cargo build --locked --release -p yasp --features saml --target-dir /src/target-saml && \
    mkdir -p /out/data && cp /src/target-saml/release/yasp /out/

FROM debian:bookworm-slim AS yasp-saml
RUN apt-get update && apt-get install -y --no-install-recommends libxmlsec1 libxmlsec1-openssl libxml2 ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 65532 --home /data nonroot
COPY --from=build-saml /out/yasp /usr/local/bin/yasp
COPY --from=build-saml --chown=65532:65532 /out/data /data
ENV YASP_LISTEN=0.0.0.0:8080 YASP_DATABASE__URL=sqlite:///data/yasp.db
VOLUME /data
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/usr/local/bin/yasp"]
CMD ["serve"]

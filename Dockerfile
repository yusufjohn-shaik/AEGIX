# syntax=docker/dockerfile:1

# Base images are pinned by digest. Update the digest deliberately when
# upgrading the toolchain or distroless runtime.
FROM rust:1-bookworm@sha256:544d4010f765adba2f996d292a7c7e17ba6e980e9e55752568d861fa292bd601 AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p aegix-cli --target x86_64-unknown-linux-musl

FROM gcr.io/distroless/static-debian12:nonroot@sha256:52dcfbabb7457ea47c82f6e13af8c8a4a1d9f7b0145142b3ecab20f2b888411d

LABEL org.opencontainers.image.title="Aegix" \
      org.opencontainers.image.description="Local-first vulnerability intelligence and security scanner" \
      org.opencontainers.image.source="https://github.com/yusufjohn-shaik/AEGIX" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/aegix /usr/local/bin/aegix
COPY LICENSE THIRD_PARTY_LICENSES.md /usr/share/doc/aegix/
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aegix"]
CMD ["--help"]

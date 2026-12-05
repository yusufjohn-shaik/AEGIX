# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p aegix-cli --target x86_64-unknown-linux-musl

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/aegix /usr/local/bin/aegix
USER nonroot:nonroot
HEALTHCHECK CMD ["/usr/local/bin/aegix", "--version"]
ENTRYPOINT ["/usr/local/bin/aegix"]
CMD ["--help"]

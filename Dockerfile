# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Base images are pinned by digest (multi-arch index); Dependabot's `docker` ecosystem
# bumps tag and digest together. Resolve by hand with
# `docker buildx imagetools inspect <image>:<tag>`.
FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder
WORKDIR /src

# Build release binary.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p rship-cli \
    && strip /src/target/release/rship

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=builder /src/target/release/rship /usr/local/bin/rship

ENV RSHIP_CONFIG=/config/config.toml
ENV RSHIP_STATE_DIR=/state

ENTRYPOINT ["/usr/local/bin/rship"]
CMD ["--help"]

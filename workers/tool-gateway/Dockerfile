# Tool gateway image (ADR 016). Built on its own so that the Python platform
# image needs no Rust toolchain.
FROM rust:1.100.1-slim-trixie AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:trixie-slim
COPY --from=build /build/target/release/kairos-tool-gateway /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["kairos-tool-gateway"]

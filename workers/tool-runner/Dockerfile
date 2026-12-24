# Tool runner image (ADR 017): the runner and the approved tools, nothing else.
# A digest here must match tools.json and policy_engine.gateway; a unit test
# compares the three.
FROM rust:1.100.1-alpine AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock tools.json ./
COPY src ./src
RUN cargo build --release --locked

FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY --from=projectdiscovery/subfinder@sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf /usr/local/bin/subfinder /usr/local/bin/
COPY --from=projectdiscovery/dnsx@sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec /usr/local/bin/dnsx /usr/local/bin/
COPY --from=projectdiscovery/httpx@sha256:2dece1996bc88c191c0ec179c9fb4c8d04e3df5abb69584ee13a907ff0200360 /usr/local/bin/httpx /usr/local/bin/
COPY --from=projectdiscovery/katana@sha256:5ef26e3fe506130acd818f098e63c4b295b399af501df29a9509d5c872b5e456 /usr/local/bin/katana /usr/local/bin/
COPY --from=build /build/target/release/kairos-tool-runner /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["kairos-tool-runner"]

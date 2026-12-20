# Multi-stage pure-Rust container image for persica.
# Builds with zero C or assembly dependencies and runs as non-root UID 65532
# inside a shell-free distroless runtime image.

FROM docker.io/library/rust:1.94.1-slim AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p persica-server --bin persica && \
    install -d -m 0700 -o 65532 -g 65532 /var/lib/persica

FROM gcr.io/distroless/base-debian12:nonroot

COPY --from=builder /src/target/release/persica /usr/local/bin/persica
COPY --from=builder --chown=65532:65532 /var/lib/persica /var/lib/persica

USER 65532:65532
WORKDIR /var/lib/persica

EXPOSE 8080 8443

ENTRYPOINT ["/usr/local/bin/persica"]
CMD ["--help"]

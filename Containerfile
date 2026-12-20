# Match the builder and runtime glibc versions. Rust unwinding needs libgcc_s.
FROM docker.io/library/rust:1.94.1-slim-bookworm@sha256:cf9dd0ec73e75f827fe59123fff9dc65af1a1c8363c3c31ee8d7f8ad0b6a5fb2 AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p persica-server --bin persica && \
    install -d -m 0700 /state/persica

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

COPY --from=builder /src/target/release/persica /usr/local/bin/persica
# Copy the directory itself so a new named volume inherits its mode and owner.
COPY --from=builder --chown=65532:65532 /state/ /var/lib/

USER 65532:65532
WORKDIR /var/lib/persica
RUN ["persica", "--version"]

EXPOSE 8080 8443

ENTRYPOINT ["/usr/local/bin/persica"]
CMD ["--help"]

FROM rust:1-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p recall-team-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin recall
COPY --from=builder /app/target/release/recall-team-server /usr/local/bin/recall-team-server
ENV RECALL_TEAM_LOG_FORMAT=json
USER recall
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/recall-team-server"]
CMD ["serve", "--listen", "0.0.0.0:8080"]

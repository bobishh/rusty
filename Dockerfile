FROM rust:1.98-bookworm AS build
WORKDIR /app

COPY Cargo.toml Cargo.lock ./

# Compile the stable dependency graph before copying Lighthouse sources. This
# layer is reused until Cargo manifests or pinned dependencies change.
RUN mkdir src \
    && printf 'pub fn dependency_cache() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked --features tincanban-publication \
    && rm -rf src

COPY src ./src
ARG RUSTY_BUILD_SHA=unknown
ENV RUSTY_BUILD_SHA=$RUSTY_BUILD_SHA
ARG RUSTY_SDK_SHA=unknown
ENV RUSTY_SDK_SHA=$RUSTY_SDK_SHA
# Rebuild only the root package after replacing the placeholder sources.
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked --features tincanban-publication

FROM debian:bookworm-slim
LABEL service="mesh-lighthouse"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /data lighthouse \
    && mkdir /data && chown lighthouse:lighthouse /data
COPY --from=build /app/target/release/mesh-lighthouse /usr/local/bin/mesh-lighthouse
COPY entrypoint.sh /usr/local/bin/lighthouse-entrypoint
USER lighthouse
EXPOSE 8080
CMD ["/bin/sh", "/usr/local/bin/lighthouse-entrypoint"]

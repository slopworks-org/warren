# Multi-stage container build for warren-server.
# Run with --network host --cap-add NET_ADMIN --device /dev/net/tun -v warren:/var/lib/warren
FROM rust:1.101-trixie AS builder
ARG WARREN_BUILD_VERSION=""
ENV WARREN_BUILD_VERSION=${WARREN_BUILD_VERSION}
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add "$(uname -m)-unknown-linux-musl"
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY dist ./dist
RUN triple="$(uname -m)-unknown-linux-musl" \
 && env "CC_$(echo "$triple" | tr - _)=musl-gcc" \
    cargo build --release --locked -p warren-server --target "$triple" \
 && cp "target/$triple/release/warren-server" /usr/local/bin/warren-server

FROM alpine:3.22
RUN apk add --no-cache nftables iptables
COPY --from=builder /usr/local/bin/warren-server /usr/local/bin/warren-server
COPY dist/server.toml /etc/warren/server.toml
ENV WARREN_CONFIG=/etc/warren/server.toml
VOLUME /var/lib/warren
ENTRYPOINT ["/usr/local/bin/warren-server"]

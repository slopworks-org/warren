# Linux build and test environment (used by scripts/linux.sh).
FROM rust:1.101-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping nftables iptables curl procps tcpdump wireguard-tools \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add clippy rustfmt

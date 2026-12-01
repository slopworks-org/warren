# Warren

**Self-hosted WireGuard mesh VPN with a single-binary VPS hub, web admin, tiny agents for OpenWrt, Linux, and macOS, and a native Android app.**

[![Latest release](https://img.shields.io/github/v/release/slopworks-org/warren?style=flat&label=Release)](https://github.com/slopworks-org/warren/releases/latest)
[![Platforms: Linux, OpenWrt, macOS, Android](https://img.shields.io/badge/Platforms-Linux%20%7C%20OpenWrt%20%7C%20macOS%20%7C%20Android-blue?style=flat)](#quick-start)
[![Rust 1.92+](https://img.shields.io/badge/Rust-1.92%2B-CE422B?style=flat&logo=rust&logoColor=white)](#build)
[![License: AGPL-3.0-or-later](https://img.shields.io/github/license/slopworks-org/warren?style=flat)](LICENSE)

Connect routers, home servers, laptops, and phones into a private WireGuard overlay network through one small VPS. Devices dial out to the hub, so Warren works behind NAT and CGNAT with no open ports at home.

- **Single-binary hub server** — One Rust binary bundles the WireGuard hub, automatic Let's Encrypt HTTPS, web admin UI, HTTP API, and SQLite.
- **Tiny router and host agent** — Sub-megabyte static binary for OpenWrt and Linux, also supported on macOS (`wireguard-go`). Agents on the same LAN connect directly and fall back to the VPS if that path breaks.
- **Mobile and WireGuard clients** — Enroll phones with the native Android app or scan a QR code in the standard WireGuard app.
- **Access control built in** — Users and roles, TOTP two-factor login, device groups, ACL rules, and an audit log.

## Quick start

Requires a Linux VPS with a domain pointed at it and ports `80/tcp`, `443/tcp`, and `51820/udp` open.

1. Install the server on the VPS:
   ```sh
   curl -fsSL https://github.com/slopworks-org/warren/releases/latest/download/install.sh | sh
   ```
   Choose **Server** and enter your domain and email when prompted. The script uses `sudo` if needed, installs `warren-server`, writes `/etc/warren/server.toml` (see [`dist/server.toml`](dist/server.toml) for all options), creates the `admin` account, and prints its password. Run the same command again to upgrade.

2. Sign in at `https://warren.example.com`, open **Devices → Add device**, and enroll a device:
   - **Linux, macOS, and OpenWrt**: create an agent token and run:
     ```sh
     curl -fsSL https://github.com/slopworks-org/warren/releases/latest/download/install.sh | sh
     ```
     On OpenWrt, use `wget -qO- https://github.com/slopworks-org/warren/releases/latest/download/install.sh | sh`. On macOS, install `wireguard-go` first (`brew install wireguard-go`). Enter the server URL and token when prompted, or skip and run `warren up` later.
   - **Android or WireGuard app**: scan the QR code in the Warren Android app or any WireGuard client.

For non-interactive installs, pass options after `sh -s --` (run `install.sh --help` for flags). Prebuilt binaries, the OpenWrt `.ipk`, and the Android APK are on [GitHub Releases](https://github.com/slopworks-org/warren/releases). Run `warren --help` and `warren-server --help` for CLI commands, service controls, and updates.

## Build

Requires [just](https://github.com/casey/just), Rust 1.92+, and Docker (for Linux server builds). Outputs go to `dist/out/`.

```sh
just server amd64      # or arm64
just agent aarch64     # or armv7, x86_64, macos-aarch64, macos-x86_64
just ipk               # OpenWrt package
```

See [android/README.md](android/README.md) to build the Android app.

## License

[AGPL-3.0-or-later](LICENSE)

# Warren

**Self-hosted WireGuard mesh VPN with a single-binary VPS hub, web admin, tiny agents for OpenWrt, Linux, and macOS, and a native Android app.**

[![Latest release](https://img.shields.io/github/v/release/slopworks-org/warren?style=flat&label=Release)](https://github.com/slopworks-org/warren/releases/latest)
[![Platforms: Linux, OpenWrt, macOS, Android](https://img.shields.io/badge/Platforms-Linux%20%7C%20OpenWrt%20%7C%20macOS%20%7C%20Android-blue?style=flat)](#quick-start)
[![Rust 1.92+](https://img.shields.io/badge/Rust-1.92%2B-CE422B?style=flat&logo=rust&logoColor=white)](#build)
[![License: AGPL-3.0-or-later](https://img.shields.io/github/license/slopworks-org/warren?style=flat)](LICENSE)

Connect routers, home servers, laptops, and phones into a private WireGuard overlay network through one small VPS. Devices dial out to the hub, so Warren works behind NAT and CGNAT with no open ports at home.

- **Single-binary hub server** — One Rust binary bundles the WireGuard hub, automatic Let's Encrypt HTTPS, web admin UI, HTTP API, and SQLite.
- **Tiny router and host agent.** The sub-megabyte static agent runs on OpenWrt and Linux. On macOS it uses `wireguard-go`. Agents and the Android app encrypt all authorized peer traffic end-to-end between their own WireGuard keys, using a shared LAN directly when available and a blind UDP relay otherwise.
- **Mobile client** — Enroll phones with the native Warren Android app using a one-time QR code.
- **Access control built in** — Users and roles, TOTP two-factor login, device groups, symmetric ACL rules, and an audit log.

The hub manages registration, peer public keys, and symmetric access policy without forwarding peer traffic. When peers fall back to the blind UDP relay, the relay sees only device addresses, packet sizes, and timing; only the two endpoints hold the WireGuard session keys. The admin device list shows each device's E2EE peer count, and `warren status` shows which transport each peer uses.

## Quick start

Requires a Linux VPS with a domain pointed at it and ports `80/tcp`, `443/tcp`, `51820/udp`, and `51821/udp` open.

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
     On OpenWrt, use `wget -qO- https://github.com/slopworks-org/warren/releases/latest/download/install.sh | sh`. On OpenWrt, Warren leaves firewall and `dnsmasq` untouched by default; configure `warren0` in LuCI (`VPN → Warren` / `Network → Firewall`), or pass `--setup-firewall` to opt in to automatic firewall zone setup. When LuCI (OpenWrt 24.10+) is installed, `install.sh` installs `luci-app-warren` automatically (pass `--luci off` to skip or `--luci on` to require it). On macOS, install `wireguard-go` first (`brew install wireguard-go`). Enter the server URL and token when prompted, or skip and run `warren up` later.
   - **Android**: select **Warren Android app**, create a one-time enrollment QR code, and scan it in the Warren Android app.

For non-interactive installs, pass options after `sh -s --` (run `install.sh --help` for flags). Prebuilt binaries, the OpenWrt `.ipk` packages (`warren` and `luci-app-warren`), and the Android APK are on [GitHub Releases](https://github.com/slopworks-org/warren/releases). Run `warren --help` and `warren-server --help` for CLI commands, service controls, and updates.

## Build

Requires [just](https://github.com/casey/just), Rust 1.92+, and Docker (for Linux server builds). Outputs go to `dist/out/`.

```sh
just server amd64      # or arm64
just agent aarch64     # or armv7, x86_64, macos-aarch64, macos-x86_64
just ipk               # OpenWrt agent package
just luci-ipk          # OpenWrt LuCI web interface package
```

See [android/README.md](android/README.md) to build the Android app.

## License

[AGPL-3.0-or-later](LICENSE)

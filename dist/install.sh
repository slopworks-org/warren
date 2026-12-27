#!/bin/sh
# Installs or upgrades Warren from GitHub releases (Linux, macOS, OpenWrt):
#   curl -fsSL https://github.com/slopworks-org/warren/releases/latest/download/install.sh | sh
#   wget -qO-  https://github.com/slopworks-org/warren/releases/latest/download/install.sh | sh   # OpenWrt
# Non-interactive: pass options after 'sh -s --' (see --help). Re-run to upgrade in place.
# Env overrides: WARREN_CHANNEL=main|release, WARREN_VERSION=<tag>, WARREN_BASE_URL=<url>.
set -eu

repo=slopworks-org/warren
usage="usage: install.sh [server|agent] [options]
  Interactive (recommended):
    curl -fsSL https://github.com/$repo/releases/latest/download/install.sh | sh
  Server options:
    server --domain <domain> --email <email> [--channel <release|main> | --version <tag>]
  Agent options:
    agent [--server <url> --token <token> [--name <name>]] [--remote <on|off>] [--luci <on|off>] [--setup-firewall] [--channel <release|main> | --version <tag>]"

work='' root_ready=''

die() { echo "warren install: $*" >&2; exit 1; }
say() { echo "==> $*"; }
is_openwrt() { [ -f /etc/openwrt_release ]; }
has_apk() { command -v apk >/dev/null 2>&1; }
has_systemd() { [ -d /run/systemd/system ]; }
has_tty() { [ -r /dev/tty ] && [ -w /dev/tty ] && (: </dev/tty) 2>/dev/null; }
run_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }

main() {
  mode='' domain='' email='' server='' token='' name='' remote='' luci='' setup_firewall=''
  version=${WARREN_VERSION:-latest} version_set=${WARREN_VERSION:+1}
  channel=${WARREN_CHANNEL-release} channel_set=${WARREN_CHANNEL+1}
  while [ $# -gt 0 ]; do
    case "$1" in
      -h | --help) printf '%s\n' "$usage"; exit 0 ;;
      server | agent) [ -z "$mode" ] || die "mode already set to $mode"; mode=$1; shift ;;
      --setup-firewall) setup_firewall=1; shift ;;
      --domain | --email | --server | --token | --name | --version | --channel | --remote | --luci)
        [ $# -ge 2 ] || die "$1 needs a value"
        case "$1" in
          --domain) domain=$2 ;; --email) email=$2 ;; --server) server=$2 ;;
          --token) token=$2 ;; --name) name=$2 ;;
          --version) version=$2; version_set=1 ;;
          --channel) channel=$2; channel_set=1 ;;
          --remote) case "$2" in on | off) remote=$2 ;; *) die "--remote needs on or off" ;; esac ;;
          --luci) case "$2" in on | off) luci=$2 ;; *) die "--luci needs on or off" ;; esac ;;
        esac
        shift 2 ;;
      *) die "unknown option $1
$usage" ;;
    esac
  done
  server_opts='' agent_opts=''
  [ -z "$domain$email" ] || server_opts=1
  [ -z "$server$token$name$remote$luci$setup_firewall" ] || agent_opts=1
  [ -z "$server_opts" ] || [ -z "$agent_opts" ] || die "cannot combine server options (--domain, --email) with agent options"
  if [ -n "$server_opts" ]; then
    [ -n "$mode" ] || mode=server
    [ "$mode" = server ] || die "--domain and --email are only for server installs"
  fi
  if [ -n "$agent_opts" ]; then
    [ -n "$mode" ] || mode=agent
    [ "$mode" = agent ] || die "--server, --token, --name, --remote, --luci and --setup-firewall are only for agent installs"
  fi
  case "$channel" in release | main) ;; *) die "--channel needs release or main" ;; esac
  [ -z "$channel_set" ] || [ -z "$version_set" ] || die "--channel and --version cannot be combined"
  os=$(uname -s)
  case "$os" in Linux | Darwin) ;; *) die "Warren runs on Linux and macOS only" ;; esac
  [ -n "$mode" ] || select_mode
  case "$os-$mode" in Linux-* | Darwin-agent) ;; *) die "the server runs on Linux only" ;; esac

  work=$(mktemp -d)
  trap 'rm -rf "${work:-}"' EXIT

  if [ -n "${WARREN_BASE_URL:-}" ]; then
    base=$WARREN_BASE_URL
  elif [ "$channel" = main ]; then
    fetch "https://github.com/$repo/releases/download/channel-main/channel.kv" "$work/channel.kv" ||
      die "cannot fetch the main channel manifest"
    tag=$(LC_ALL=C awk -F= '
      /^tag=/ { if (++c != 1 || $0 !~ /^tag=main-[0-9]+-g[0-9a-f]+$/) exit 1; t=$2 }
      END { if (c != 1) exit 1; print t }
    ' "$work/channel.kv") || die "invalid main channel tag"
    version=$tag base="https://github.com/$repo/releases/download/$tag"
  elif [ "$version" = latest ]; then
    base="https://github.com/$repo/releases/latest/download"
  else
    base="https://github.com/$repo/releases/download/$version"
  fi

  "install_$mode"
}

fetch() { # <url> <file>
  if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else die "need curl or wget"
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

fetch_checksums() {
  [ -f "$work/SHA256SUMS" ] || fetch "$base/SHA256SUMS" "$work/SHA256SUMS" ||
    die "no release $version at github.com/$repo"
}

download() {
  fetch_checksums
  for f in "$@"; do
    fetch "$base/$f" "$work/$f" || die "cannot download $f"
    want=$(awk -v f="$f" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")
    [ -n "$want" ] && [ "$(sha256 "$work/$f")" = "$want" ] || die "checksum mismatch for $f"
  done
}

find_luci_ipk() {
  LC_ALL=C awk '
    { n = $2; sub(/^\*/, "", n); if (n ~ /^luci-app-warren_[A-Za-z0-9.+~-]+_all\.ipk$/) { if (++c > 1) exit 1; f = n } }
    END { if (c == 1) print f }
  ' "$work/SHA256SUMS"
}

# install(1) without coreutils (OpenWrt busybox lacks it).
put() { # <mode> <from> <to>
  run_root mkdir -p "$(dirname "$3")" && run_root cp "$2" "$3.new" &&
    run_root chmod "$1" "$3.new" && run_root mv -f "$3.new" "$3"
}

# Prompts on /dev/tty so interactive input works when piped via 'curl … | sh'.
ask() { # <prompt>
  printf '%s' "$1" >/dev/tty
  if ! IFS= read -r reply </dev/tty; then printf '\n' >/dev/tty; die "aborted"; fi
  while :; do
    case "$reply" in
      ' '* | '	'*) reply=${reply#?} ;;
      *' ' | *'	') reply=${reply%?} ;;
      *) break ;;
    esac
  done
}

ensure_root() {
  if [ "$(id -u)" -eq 0 ] || [ -n "$root_ready" ]; then return 0; fi
  command -v sudo >/dev/null 2>&1 || die "run as root (sudo is not installed)"
  if ! sudo -n -v 2>/dev/null; then
    has_tty || die "run as root or with passwordless sudo"
    say "Requesting root privileges via sudo"
    sudo -v </dev/tty || die "root privileges are required"
  fi
  root_ready=1
}

file_exists() { # <path>
  dir=$(dirname "$1")
  if [ "$(id -u)" -eq 0 ] || [ -x "$dir" ]; then [ -f "$1" ]
  elif [ ! -e "$dir" ]; then return 1
  else ensure_root; run_root test -f "$1"
  fi
}

select_mode() {
  if [ "$os" = Darwin ] || is_openwrt || ! has_systemd; then mode=agent; return 0; fi
  has_server='' has_agent=''
  file_exists /etc/warren/server.toml && has_server=1
  file_exists /etc/warren/agent.conf && has_agent=1
  if [ -n "$has_server" ] && [ -z "$has_agent" ]; then mode=server; say "Detected existing Warren server; upgrading"; return 0; fi
  if [ -n "$has_agent" ] && [ -z "$has_server" ]; then mode=agent; say "Detected existing Warren agent; upgrading"; return 0; fi
  has_tty || die "$usage"
  printf '%s\n' \
    "What would you like to install?" \
    "  1) Server (VPS hub and web admin)" \
    "  2) Agent (connect this device to a Warren server)" >/dev/tty
  while [ -z "$mode" ]; do
    ask "Select [1-2]: "
    case "$reply" in
      1 | server | Server) mode=server ;;
      2 | agent | Agent) mode=agent ;;
      *) echo "Please enter 1 (server) or 2 (agent)." >/dev/tty ;;
    esac
  done
}

prompt_server_config() {
  if [ -z "$domain" ] || [ -z "$email" ]; then
    has_tty || die "a first install needs --domain and --email"
  fi
  while [ -z "$domain" ]; do
    ask "Domain name (e.g. warren.example.com): "
    reply=${reply#https://}; reply=${reply#http://}; reply=${reply%%/*}
    case "$reply" in
      '') echo "Domain name is required." >/dev/tty ;;
      *[!A-Za-z0-9.-]* | .* | *. | *..*) echo "Enter a plain domain name, e.g. warren.example.com." >/dev/tty ;;
      *.*) domain=$reply ;;
      *) echo "Enter a full domain name, e.g. warren.example.com." >/dev/tty ;;
    esac
  done
  while [ -z "$email" ]; do
    ask "Email for Let's Encrypt certificates: "
    case "$reply" in
      '') echo "Email is required." >/dev/tty ;;
      *\"* | *\\* | *' '* | *'	'*) echo "Enter a valid email address." >/dev/tty ;;
      ?*@?*.?*) email=$reply ;;
      *) echo "Enter a valid email address, e.g. you@example.com." >/dev/tty ;;
    esac
  done
}

prompt_agent_registration() {
  has_tty || return 0
  if [ -n "$token" ] && [ -z "$server" ]; then
    while [ -z "$server" ]; do
      ask "Server URL (e.g. https://warren.example.com): "
      [ -n "$reply" ] && server=$reply || echo "Server URL is required." >/dev/tty
    done
    return 0
  fi
  [ -z "$token" ] || return 0
  if [ -z "$server" ]; then
    printf '%s\n' "Register this device now? (Leave empty to skip and run 'warren up' later.)" >/dev/tty
    ask "Server URL (e.g. https://warren.example.com): "
    [ -n "$reply" ] || return 0
    server=$reply
  fi
  ask "Registration token (wrt_…): "
  if [ -z "$reply" ]; then say "Skipping registration"; server=''; return 0; fi
  token=$reply
  if [ -z "$name" ]; then ask "Device name (leave empty for hostname): "; name=$reply; fi
}

rewrite_server_channel() { # <file> <channel|empty-to-remove>
  LC_ALL=C awk -v ch="$2" '
    function emit(p) { if (ch != "") printf "%schannel = \"%s\"\n", p, ch }
    function flush() { printf "%s", b; b = "" }
    function fin() { if (s == "update" && !h) { emit(""); h = 1 } flush() }
    BEGIN { s = "root"; u = "(update|\"update\"|'\''update'\'')"; c = "(channel|\"channel\"|'\''channel'\'')" }
    {
      sub(/\r$/, "")
      if (/^[ \t]*\[/) {
        fin()
        s = ($0 ~ "^[ \t]*\\[[ \t]*" u "[ \t]*\\]([ \t]*(#.*)?)?$") ? "update" : "other"
        if (s == "update") has_u = 1
      } else if (s == "update" && /^[ \t]*$/) { b = b $0 "\n"; next }
      else {
        flush()
        if ((s == "update" && $0 ~ "^[ \t]*" c "[ \t]*=") || (s == "root" && $0 ~ "^[ \t]*" u "[ \t]*\\.[ \t]*" c "[ \t]*=")) {
          emit(s == "root" ? "update." : ""); h = 1; tb = 0; next
        }
      }
      print; tb = /^[ \t]*$/
    }
    END { fin(); if (!has_u && !h && ch != "") { if (NR && !tb) print ""; print "[update]"; emit("") } }
  ' "$1"
}

set_server_channel() { # <config> <channel>
  cfg=$1 target=$2 orig=$work/server.toml.orig tmp=$work/server.toml.new probe=$work/channel-probe.toml
  printf 'domain = "example.com"\n[tls]\nmode = "self-signed"\n[update]\nchannel = "release"\n' > "$probe"
  if /usr/local/bin/warren-server --config "$probe" check-config >/dev/null 2>&1; then
    want=$target
  elif [ "$target" = release ]; then
    # Older stable releases (e.g. v0.4.0) reject [update] channel and default to release.
    want=''
  else
    echo "warning: this warren-server build does not support update channels; leaving $cfg unchanged" >&2
    return 0
  fi
  run_root cat "$cfg" > "$orig" || die "cannot read $cfg"
  rewrite_server_channel "$orig" "$want" > "$tmp"
  if ! /usr/local/bin/warren-server --config "$tmp" check-config >/dev/null 2>&1; then
    if [ -n "$want" ]; then echo "warning: could not update $cfg; set [update] channel = \"$want\" manually" >&2
    else echo "warning: could not update $cfg; remove [update] channel manually" >&2
    fi
    return 0
  fi
  if [ "$(sha256 "$orig")" != "$(sha256 "$tmp")" ]; then
    run_root cp -p "$cfg" "$cfg.new" &&
      run_root sh -c 'cat "$1" > "$2"' _ "$tmp" "$cfg.new" &&
      run_root mv -f "$cfg.new" "$cfg" || { run_root rm -f "$cfg.new"; die "cannot update $cfg"; }
    say "Updated $cfg (update channel: $target)"
  fi
}

install_server() {
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "no server build for $(uname -m)" ;;
  esac
  has_systemd || die "the server installer needs systemd"
  upgrade=''
  file_exists /etc/warren/server.toml && upgrade=1
  [ -n "$upgrade" ] || prompt_server_config

  ensure_root
  say "Downloading warren-server ($version, $arch)"
  download "warren-server-linux-$arch" warren-server.service
  put 0755 "$work/warren-server-linux-$arch" /usr/local/bin/warren-server
  put 0644 "$work/warren-server.service" /etc/systemd/system/warren-server.service
  if [ -z "$upgrade" ]; then
    printf 'domain = "%s"\nacme_email = "%s"\n' "$domain" "$email" > "$work/server.toml"
    [ "$channel" != main ] || printf '\n[update]\nchannel = "main"\n' >> "$work/server.toml"
    put 0644 "$work/server.toml" /etc/warren/server.toml
    say "Wrote /etc/warren/server.toml; more options: https://github.com/$repo/blob/main/dist/server.toml"
    # Before starting so the server never logs a setup link.
    if admin=$(run_root /usr/local/bin/warren-server --config /etc/warren/server.toml create-admin admin 2>&1); then
      created=1
    else
      created=''; echo "warning: $admin" >&2
    fi
  elif [ -n "$channel_set" ]; then
    set_server_channel /etc/warren/server.toml "$channel"
  fi
  run_root systemctl daemon-reload
  run_root systemctl enable warren-server >/dev/null 2>&1
  run_root systemctl restart warren-server
  say "$(/usr/local/bin/warren-server --version) is running"
  if [ -z "$upgrade" ]; then
    if [ -n "$created" ]; then
      echo "Sign in at https://$domain as admin and change the password:"
      echo "$admin" | sed -n 's/^Password: /  password: /p'
    else
      echo "Create an admin with 'warren-server create-admin <name>'"
      echo "or set a new password with 'warren-server reset-password <name>'."
    fi
  fi
  echo "If a firewall is in front of this server, allow 80/tcp, 443/tcp, 51820/udp and 51821/udp (or your configured ports)."
}

has_wireguard_go() {
  command -v wireguard-go >/dev/null 2>&1 || [ -x /opt/homebrew/bin/wireguard-go ] || [ -x /usr/local/bin/wireguard-go ]
}

print_openwrt_firewall_note() {
  if is_openwrt && [ -z "$setup_firewall" ]; then
    echo "OpenWrt note: Warren leaves firewall and dnsmasq untouched by default."
    echo "Configure warren0 in LuCI (VPN -> Warren / Network -> Firewall), or re-run with --setup-firewall."
  fi
}

openwrt_has_pkg() { # <pkg>
  if has_apk; then run_root apk info -e "$1" >/dev/null 2>&1
  else printf '%s\n' "$openwrt_installed" | grep -q "^$1 "
  fi
}

install_openwrt_luci() {
  fetch_checksums
  luci_ipk=$(find_luci_ipk) || die "multiple luci-app-warren packages in SHA256SUMS"
  if [ -z "$luci_ipk" ]; then
    [ "$luci" != on ] || die "release $version does not include luci-app-warren"
    say "Skipping LuCI UI (not included in release $version)"
    return 0
  fi
  say "Downloading $luci_ipk"
  download "$luci_ipk"
  if has_apk; then
    mkdir -p "$work/luci-pkg" "$work/luci-data"
    tar -xzf "$work/$luci_ipk" -C "$work/luci-pkg" || die "cannot unpack $luci_ipk"
    [ -f "$work/luci-pkg/data.tar.gz" ] || die "invalid $luci_ipk (missing data.tar.gz)"
    tar -xzf "$work/luci-pkg/data.tar.gz" -C "$work/luci-data" || die "cannot unpack $luci_ipk data"
    luci_files=$(cd "$work/luci-data" && find . -type f)
    [ -n "$luci_files" ] || die "empty $luci_ipk"
    for rel in $luci_files; do
      rel=${rel#./}
      case "$rel" in *../* | /* | ..) die "invalid path in $luci_ipk" ;; esac
      mode=0644; [ ! -x "$work/luci-data/$rel" ] || mode=0755
      put "$mode" "$work/luci-data/$rel" "/$rel"
    done
    run_root rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
    run_root rm -rf /tmp/luci-modulecache/
    run_root /etc/init.d/rpcd reload 2>/dev/null || true
  else
    run_root opkg install --force-downgrade "$work/$luci_ipk" || die "cannot install $luci_ipk"
  fi
  luci_installed=1
  say "Installed LuCI UI ($luci_ipk)"
}

install_agent() {
  [ "$luci" != on ] || is_openwrt || die "--luci on is only supported on OpenWrt"
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    armv7*) arch=armv7 ;;
    *) die "no agent build for $(uname -m)" ;;
  esac
  asset=warren-linux-$arch plist=/Library/LaunchDaemons/org.slopworks.warren.plist
  want_luci='' luci_installed='' openwrt_installed=''
  if [ "$os" = Darwin ]; then
    [ "$arch" != armv7 ] || die "no agent build for $(uname -m)"
    # Homebrew refuses to run as root, so the installer cannot do this itself.
    has_wireguard_go || die "the agent needs wireguard-go; install it first: brew install wireguard-go"
    bin=/usr/local/bin/warren asset=warren-macos-$arch
    ensure_root
    say "Downloading the agent ($version, macOS $arch)"
    download "$asset" org.slopworks.warren.plist
    put 0644 "$work/org.slopworks.warren.plist" "$plist"
  elif is_openwrt; then
    bin=/usr/bin/warren
    ensure_root
    packages=kmod-wireguard
    [ "$remote" != on ] || packages="$packages curl ca-bundle"
    has_apk || openwrt_installed=$(run_root opkg list-installed)
    if [ "$luci" = on ]; then
      want_luci=1; packages="$packages luci-base rpcd-mod-ucode"
    elif [ -z "$luci" ]; then
      if openwrt_has_pkg luci-base && openwrt_has_pkg rpcd-mod-ucode; then want_luci=1
      elif openwrt_has_pkg luci-base; then say "Skipping LuCI UI (requires OpenWrt 24.10+ with rpcd-mod-ucode)"
      fi
    fi
    missing=''
    for package in $packages; do openwrt_has_pkg "$package" || missing="$missing $package"; done
    if [ -n "$missing" ]; then
      say "Installing$missing"
      if has_apk; then run_root apk update >/dev/null && run_root apk add $missing || die "cannot install$missing"
      else run_root opkg update >/dev/null && run_root opkg install $missing || die "cannot install$missing"
      fi
    fi
    say "Downloading the agent ($version, $arch)"
    download "$asset" warren.init ${setup_firewall:+warren.uci-defaults}
    put 0755 "$work/warren.init" /etc/init.d/warren
    # Opt-in firewall zone for the tunnel; the script does nothing if it exists.
    [ -z "$setup_firewall" ] || run_root sh "$work/warren.uci-defaults"
  else
    bin=/usr/local/bin/warren
    ensure_root
    run_root modprobe wireguard 2>/dev/null ||
      echo "warning: cannot load the wireguard kernel module; the agent needs it" >&2
    say "Downloading the agent ($version, $arch)"
    download "$asset" warren.service
    if has_systemd; then
      put 0644 "$work/warren.service" /etc/systemd/system/warren.service
      run_root systemctl daemon-reload
    fi
  fi
  put 0755 "$work/$asset" "$bin"
  say "Installed $("$bin" version) to $bin"
  [ -z "$want_luci" ] || install_openwrt_luci

  run_root test -f /etc/warren/agent.conf || prompt_agent_registration
  if [ -n "$token" ]; then
    [ -n "$server" ] || die "--token needs --server"
    set -- up --server "$server" --token "$token"
    [ -z "$name" ] || set -- "$@" --name "$name"
    run_root "$bin" "$@"
  fi
  [ -z "$channel_set" ] || run_root "$bin" update --channel "$channel"
  [ -z "$remote" ] || run_root "$bin" update --remote "$remote"
  if ! run_root test -f /etc/warren/agent.conf; then
    echo "Not registered yet. Create a token in the admin (Devices → Add device), then run:"
    echo "  $bin up --server https://warren.example.com --token wrt_…"
    if "$bin" service --help >/dev/null 2>&1; then echo "  $bin service install"
    else echo "and run this installer again, or start the service yourself."
    fi
    [ -z "$luci_installed" ] || echo "Or open LuCI (VPN -> Warren) to enroll this router and configure fwmark."
    print_openwrt_firewall_note
    return
  fi
  if { [ "$os" = Darwin ] || is_openwrt || has_systemd; } && "$bin" service --help >/dev/null 2>&1; then
    run_root "$bin" service install
  # Older pinned releases only support external service setup.
  elif [ "$os" = Darwin ]; then
    run_root launchctl bootout system/org.slopworks.warren 2>/dev/null || true
    run_root launchctl bootstrap system "$plist"
  elif is_openwrt; then
    run_root /etc/init.d/warren enable
    run_root /etc/init.d/warren restart
  elif has_systemd; then
    run_root systemctl enable warren >/dev/null 2>&1
    run_root systemctl restart warren
  else
    echo "No systemd: run '$bin run' under your init system."
    return
  fi
  say "The agent is running; check it with: warren status"
  echo "Use 'warren update' to install official releases. Update checks require curl and system CA certificates."
  print_openwrt_firewall_note
}

main "$@"

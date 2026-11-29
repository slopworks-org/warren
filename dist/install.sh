#!/bin/sh
# Installs or upgrades Warren from the GitHub release, on a VPS or a device:
#   curl -fsSL https://github.com/slopworks-org/warren/releases/latest/download/install.sh \
#     | sudo sh -s -- server --domain warren.example.com --email you@example.com
#   curl -fsSL …/install.sh | sudo sh -s -- agent --server https://warren.example.com --token wrt_…
# On macOS the agent needs wireguard-go: brew install wireguard-go.
# On OpenWrt, which has no curl by default: wget -qO- …/install.sh | sh -s -- agent …
# Run it again to upgrade a server or an older agent; config and registration are kept.
# For agents that support it, use warren update. Pass --remote on to opt in locally.
# Select commit builds with --channel main or WARREN_CHANNEL=main (default: release).
# The main channel installer is at releases/download/channel-main/install.sh.
# WARREN_VERSION=v0.2.0 (or --version) pins a release instead of the latest;
# WARREN_BASE_URL takes the files from elsewhere, e.g. a mirror or a test server.
set -eu

repo=slopworks-org/warren
usage="usage: install.sh server --domain <domain> --email <email> [--channel <release|main> | --version <tag>]
       install.sh agent [--server <url> --token <token> [--name <name>]] [--remote <on|off>] [--channel <release|main> | --version <tag>]"

die() { echo "warren install: $*" >&2; exit 1; }
say() { echo "==> $*"; }

mode=${1:-}
[ $# -gt 0 ] && shift
version=${WARREN_VERSION:-latest}
version_set=${WARREN_VERSION:+1}
channel=${WARREN_CHANNEL-release}
channel_set=${WARREN_CHANNEL+1}
domain='' email='' server='' token='' name='' remote=''
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "$1 needs a value"
  case "$1" in
    --domain) domain=$2 ;;
    --email) email=$2 ;;
    --server) server=$2 ;;
    --token) token=$2 ;;
    --name) name=$2 ;;
    --version) version=$2; version_set=1 ;;
    --channel) channel=$2; channel_set=1 ;;
    --remote)
      [ "$mode" = agent ] || die "--remote is only for agent installs"
      case "$2" in on | off) remote=$2 ;; *) die "--remote needs on or off" ;; esac ;;
    *) die "unknown option $1
$usage" ;;
  esac
  shift 2
done
case "$mode" in
  server | agent) ;;
  *) die "$usage" ;;
esac
case "$channel" in
  release | main) ;;
  *) die "--channel needs release or main" ;;
esac
[ -z "$channel_set" ] || [ -z "$version_set" ] || die "--channel and --version cannot be combined"
os=$(uname -s)
case "$os-$mode" in
  Linux-* | Darwin-agent) ;;
  Darwin-*) die "the server runs on Linux only" ;;
  *) die "Warren runs on Linux and macOS only" ;;
esac
[ "$(id -u)" -eq 0 ] || die "run as root (pipe to 'sudo sh -s -- …')"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() { # <url> <file>
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    die "need curl or wget"
  fi
}

if [ -n "${WARREN_BASE_URL:-}" ]; then
  base=$WARREN_BASE_URL
elif [ "$channel" = main ]; then
  fetch "https://github.com/$repo/releases/download/channel-main/channel.kv" "$work/channel.kv" ||
    die "cannot fetch the main channel manifest"
  tag=$(LC_ALL=C awk -F= '
    /^tag=/ {
      if (++count != 1 || $0 !~ /^tag=main-[0-9]+-g[0-9a-f]+$/) exit 1
      tag=$2
    }
    END { if (count != 1) exit 1; print tag }
  ' "$work/channel.kv") || die "invalid main channel tag"
  version=$tag
  base="https://github.com/$repo/releases/download/$tag"
elif [ "$version" = latest ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Downloads release assets into $work and checks them against SHA256SUMS.
download() {
  [ -f "$work/SHA256SUMS" ] || fetch "$base/SHA256SUMS" "$work/SHA256SUMS" ||
    die "no release $version at github.com/$repo"
  for f in "$@"; do
    fetch "$base/$f" "$work/$f" || die "cannot download $f"
    want=$(awk -v f="$f" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")
    [ -n "$want" ] && [ "$(sha256 "$work/$f")" = "$want" ] || die "checksum mismatch for $f"
  done
}

# install(1) without the coreutils one, which OpenWrt's busybox lacks.
put() { # <mode> <from> <to>
  mkdir -p "$(dirname "$3")" && cp "$2" "$3.new" && chmod "$1" "$3.new" && mv -f "$3.new" "$3"
}

has_systemd() { [ -d /run/systemd/system ]; }

rewrite_server_channel() { # <file> <channel|empty-to-remove>
  LC_ALL=C awk -v ch="$2" '
    function emit_channel() {
      if (ch != "") printf "channel = \"%s\"\n", ch
    }
    BEGIN {
      section = "root"
      has_update = 0
      handled = 0
      lines = 0
      trailing_blank = 0
      blanks = ""
    }
    {
      sub(/\r$/, "")
      lines++
      if ($0 ~ /^[ \t]*\[/) {
        if (section == "update" && !handled) {
          emit_channel()
          handled = 1
        }
        if (blanks != "") {
          printf "%s", blanks
          blanks = ""
        }
        if ($0 ~ /^[ \t]*\[[ \t]*(update|"update"|'\''update'\'')[ \t]*\]([ \t]*(#.*)?)?$/) {
          section = "update"
          has_update = 1
        } else {
          section = "other"
        }
        print
        trailing_blank = 0
        next
      }
      if (section == "update" && $0 ~ /^[ \t]*$/) {
        blanks = blanks $0 "\n"
        next
      }
      if (section == "update" && $0 ~ /^[ \t]*(channel|"channel"|'\''channel'\'')[ \t]*=/) {
        if (blanks != "") {
          printf "%s", blanks
          blanks = ""
        }
        emit_channel()
        handled = 1
        trailing_blank = 0
        next
      }
      if (blanks != "") {
        printf "%s", blanks
        blanks = ""
      }
      if (section == "root" && $0 ~ /^[ \t]*(update|"update"|'\''update'\'')[ \t]*\.[ \t]*(channel|"channel"|'\''channel'\'')[ \t]*=/) {
        if (ch != "") printf "update.channel = \"%s\"\n", ch
        handled = 1
        trailing_blank = 0
        next
      }
      print
      trailing_blank = ($0 ~ /^[ \t]*$/)
    }
    END {
      if (section == "update" && !handled) {
        emit_channel()
      }
      if (blanks != "") {
        printf "%s", blanks
      }
      if (!has_update && !handled && ch != "") {
        if (lines > 0 && !trailing_blank) print ""
        print "[update]"
        emit_channel()
      }
    }
  ' "$1"
}

set_server_channel() { # <config> <channel>
  cfg=$1 target=$2 tmp=$work/server.toml.new probe=$work/channel-probe.toml
  printf 'domain = "example.com"\n[tls]\nmode = "self-signed"\n[update]\nchannel = "release"\n' > "$probe"
  if /usr/local/bin/warren-server --config "$probe" check-config >/dev/null 2>&1; then
    want=$target
  elif [ "$target" = release ]; then
    # Older stable releases (e.g. v0.4.0) do not accept [update] channel and default to release.
    want=''
  else
    echo "warning: this warren-server build does not support update channels; leaving $cfg unchanged" >&2
    return 0
  fi
  rewrite_server_channel "$cfg" "$want" > "$tmp"
  if ! /usr/local/bin/warren-server --config "$tmp" check-config >/dev/null 2>&1; then
    if [ -n "$want" ]; then
      echo "warning: could not update $cfg; set [update] channel = \"$want\" manually" >&2
    else
      echo "warning: could not update $cfg; remove [update] channel manually" >&2
    fi
    return 0
  fi
  if [ "$(sha256 "$cfg")" != "$(sha256 "$tmp")" ]; then
    cp -p "$cfg" "$cfg.new" && cat "$tmp" > "$cfg.new" && mv -f "$cfg.new" "$cfg" || {
      rm -f "$cfg.new"
      die "cannot update $cfg"
    }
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
  [ -f /etc/warren/server.toml ] && upgrade=1
  if [ -z "$upgrade" ] && { [ -z "$domain" ] || [ -z "$email" ]; }; then
    die "a first install needs --domain and --email"
  fi

  say "Downloading warren-server ($version, $arch)"
  download "warren-server-linux-$arch" warren-server.service
  put 0755 "$work/warren-server-linux-$arch" /usr/local/bin/warren-server
  put 0644 "$work/warren-server.service" /etc/systemd/system/warren-server.service
  if [ -z "$upgrade" ]; then
    mkdir -p /etc/warren
    printf 'domain = "%s"\nacme_email = "%s"\n' "$domain" "$email" > /etc/warren/server.toml
    if [ "$channel" = main ]; then
      printf '\n[update]\nchannel = "main"\n' >> /etc/warren/server.toml
    fi
    say "Wrote /etc/warren/server.toml; more options: https://github.com/$repo/blob/main/dist/server.toml"
    # Before the start, so that the server never logs a setup link; the
    # log can be unreadable (journald without storage, a changed machine-id).
    if admin=$(/usr/local/bin/warren-server --config /etc/warren/server.toml create-admin admin 2>&1); then
      created=1
    else
      created=''
      echo "warning: $admin" >&2
    fi
  elif [ -n "$channel_set" ]; then
    set_server_channel /etc/warren/server.toml "$channel"
  fi
  systemctl daemon-reload
  systemctl enable warren-server >/dev/null 2>&1
  systemctl restart warren-server
  say "$(/usr/local/bin/warren-server --version) is running"
  if [ -z "$upgrade" ]; then
    if [ -n "$created" ]; then
      echo "Sign in at https://$domain as admin and change the password:"
      echo "$admin" | sed -n 's/^Password: /  password: /p'
    else
      echo "Create an admin with 'warren-server create-admin <name>'"
      echo "or set a new password with 'warren-server reset-password <name>'."
    fi
    echo "Open ports 80/tcp, 443/tcp and 51820/udp if a firewall is in front of this server."
  fi
}

has_wireguard_go() {
  command -v wireguard-go >/dev/null 2>&1 ||
    [ -x /opt/homebrew/bin/wireguard-go ] || [ -x /usr/local/bin/wireguard-go ]
}

install_agent() {
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    armv7*) arch=armv7 ;;
    *) die "no agent build for $(uname -m)" ;;
  esac
  asset=warren-linux-$arch
  plist=/Library/LaunchDaemons/org.slopworks.warren.plist
  if [ "$os" = Darwin ]; then
    [ "$arch" = armv7 ] && die "no agent build for $(uname -m)"
    # Homebrew refuses to run as root, so the installer cannot do this itself.
    has_wireguard_go || die "the agent needs wireguard-go; install it first: brew install wireguard-go"
    bin=/usr/local/bin/warren asset=warren-macos-$arch
    say "Downloading the agent ($version, macOS $arch)"
    download "$asset" org.slopworks.warren.plist
    put 0644 "$work/org.slopworks.warren.plist" "$plist"
  elif [ -f /etc/openwrt_release ]; then
    bin=/usr/bin/warren
    packages=kmod-wireguard
    if [ "$remote" = on ]; then
      packages="$packages curl ca-bundle"
    fi
    missing=''
    if command -v apk >/dev/null 2>&1; then
      for package in $packages; do
        apk info -e "$package" >/dev/null || missing="$missing $package"
      done
      if [ -n "$missing" ]; then
        say "Installing$missing"
        apk update >/dev/null && apk add $missing || die "cannot install$missing"
      fi
    else
      installed=$(opkg list-installed)
      for package in $packages; do
        echo "$installed" | grep -q "^$package " || missing="$missing $package"
      done
      if [ -n "$missing" ]; then
        say "Installing$missing"
        opkg update >/dev/null && opkg install $missing || die "cannot install$missing"
      fi
    fi
    say "Downloading the agent ($version, $arch)"
    download "$asset" warren.init warren.uci-defaults
    put 0755 "$work/warren.init" /etc/init.d/warren
    # The firewall zone for the tunnel; the script does nothing if it exists.
    sh "$work/warren.uci-defaults"
  else
    bin=/usr/local/bin/warren
    modprobe wireguard 2>/dev/null ||
      echo "warning: cannot load the wireguard kernel module; the agent needs it" >&2
    say "Downloading the agent ($version, $arch)"
    download "$asset" warren.service
    if has_systemd; then
      put 0644 "$work/warren.service" /etc/systemd/system/warren.service
      systemctl daemon-reload
    fi
  fi
  put 0755 "$work/$asset" "$bin"
  say "Installed $("$bin" version) to $bin"

  if [ -n "$token" ]; then
    [ -n "$server" ] || die "--token needs --server"
    set -- up --server "$server" --token "$token"
    [ -n "$name" ] && set -- "$@" --name "$name"
    "$bin" "$@"
  fi
  [ -z "$channel_set" ] || "$bin" update --channel "$channel"
  [ -z "$remote" ] || "$bin" update --remote "$remote"
  if [ ! -f /etc/warren/agent.conf ]; then
    echo "Not registered yet. Create a token in the admin (Devices → Add device), then:"
    echo "  $bin up --server https://warren.example.com --token wrt_…"
    echo "and run this installer again, or start the service yourself."
    return
  fi
  if { [ "$os" = Darwin ] || [ -f /etc/openwrt_release ] || has_systemd; } && "$bin" service --help >/dev/null 2>&1; then
    "$bin" service install
  # Older pinned releases only support external service setup.
  elif [ "$os" = Darwin ]; then
    launchctl bootout system/org.slopworks.warren 2>/dev/null || true
    launchctl bootstrap system "$plist"
  elif [ -f /etc/openwrt_release ]; then
    /etc/init.d/warren enable
    /etc/init.d/warren restart
  elif has_systemd; then
    systemctl enable warren >/dev/null 2>&1
    systemctl restart warren
  else
    echo "No systemd: run '$bin run' under your init system."
    return
  fi
  say "The agent is running; check it with: warren status"
  echo "Use 'warren update' to install official releases. Update checks require curl and system CA certificates."
}

"install_$mode"

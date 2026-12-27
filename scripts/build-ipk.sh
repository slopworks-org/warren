#!/bin/sh
# Packages the aarch64 agent as an OpenWrt .ipk (opkg, OpenWrt <= 24.10):
#   scripts/build-ipk.sh [opkg-architecture]   (default: aarch64_cortex-a53)
set -eu
. "$(dirname "$0")/pack-ipk.sh"
pkg_arch="${1:-aarch64_cortex-a53}"
scripts/build-agent.sh aarch64 >/dev/null
mkdir -p "$work/data/usr/bin" "$work/data/etc/init.d"
install -m 0755 dist/out/warren-linux-aarch64 "$work/data/usr/bin/warren"
install -m 0755 dist/openwrt/warren.init "$work/data/etc/init.d/warren"
cat > "$work/control/postinst" <<'POST'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
/etc/init.d/warren enable
cat <<'NOTE'
warren: firewall and dnsmasq were left untouched.
warren: configure warren0 in LuCI (VPN -> Warren / Network -> Firewall) or via UCI.
NOTE
exit 0
POST
cat > "$work/control/prerm" <<'PRERM'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
/etc/init.d/warren stop 2>/dev/null || true
/etc/init.d/warren disable 2>/dev/null || true
exit 0
PRERM
pack_ipk warren "$pkg_arch" "kmod-wireguard, curl, ca-bundle" \
  "Warren agent: keeps this router connected to a Warren server over WireGuard."

#!/bin/sh
# Packages the OpenWrt 24.10+ LuCI web interface as an architecture-independent .ipk:
#   scripts/build-luci-ipk.sh
set -eu
. "$(dirname "$0")/pack-ipk.sh"
cp -R dist/openwrt/luci/usr dist/openwrt/luci/www "$work/data/"
find "$work/data" -type f -exec chmod 0644 {} +
cat > "$work/control/postinst" <<'POST'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null || true
exit 0
POST
cp "$work/control/postinst" "$work/control/postrm"
pack_ipk luci-app-warren all "luci-base, rpcd-mod-ucode" \
  "LuCI web interface for the Warren WireGuard mesh VPN agent."

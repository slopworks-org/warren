#!/bin/sh
# Packages the OpenWrt 24.10+ LuCI web interface as an architecture-independent .ipk:
#   scripts/build-luci-ipk.sh
set -eu
cd "$(dirname "$0")/.."
version="${WARREN_BUILD_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)}"
mkdir -p dist/out
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p \
  "$work/data/usr/share/luci/menu.d" \
  "$work/data/usr/share/rpcd/acl.d" \
  "$work/data/usr/share/rpcd/ucode" \
  "$work/data/www/luci-static/resources/view/warren" \
  "$work/control"

install -m 0644 dist/openwrt/luci/usr/share/luci/menu.d/luci-app-warren.json \
  "$work/data/usr/share/luci/menu.d/luci-app-warren.json"
install -m 0644 dist/openwrt/luci/usr/share/rpcd/acl.d/luci-app-warren.json \
  "$work/data/usr/share/rpcd/acl.d/luci-app-warren.json"
install -m 0644 dist/openwrt/luci/usr/share/rpcd/ucode/luci.warren \
  "$work/data/usr/share/rpcd/ucode/luci.warren"
install -m 0644 dist/openwrt/luci/www/luci-static/resources/view/warren/overview.js \
  "$work/data/www/luci-static/resources/view/warren/overview.js"
install -m 0644 dist/openwrt/luci/www/luci-static/resources/view/warren/settings.js \
  "$work/data/www/luci-static/resources/view/warren/settings.js"

size=$(du -sk "$work/data" | cut -f1)
cat > "$work/control/control" <<CTRL
Package: luci-app-warren
Version: $version
Depends: luci-base, rpcd-mod-ucode
Architecture: all
Installed-Size: $((size * 1024))
Maintainer: Warren
Description: LuCI web interface for the Warren WireGuard mesh VPN agent.
CTRL

cat > "$work/control/postinst" <<'POST'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null || true
exit 0
POST

cat > "$work/control/postrm" <<'POSTRM'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null || true
exit 0
POSTRM

chmod 0755 "$work/control/postinst" "$work/control/postrm"
echo "2.0" > "$work/debian-binary"

# GNU tar (CI) and bsdtar (macOS) spell root ownership differently.
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
  tarx() { tar --owner=0 --group=0 --numeric-owner --format ustar -czf "$@"; }
else
  tarx() { tar --uid 0 --gid 0 --format ustar -czf "$@"; }
fi

(cd "$work/control" && tarx ../control.tar.gz ./control ./postinst ./postrm)
(cd "$work/data" && tarx ../data.tar.gz ./usr ./www)
out="dist/out/luci-app-warren_${version}_all.ipk"
(cd "$work" && tarx pkg.tar.gz ./debian-binary ./control.tar.gz ./data.tar.gz)
mv "$work/pkg.tar.gz" "$out"
ls -l "$out"

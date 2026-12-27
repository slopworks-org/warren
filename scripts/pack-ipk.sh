# Shared OpenWrt .ipk packager sourced by scripts/build-ipk.sh and scripts/build-luci-ipk.sh.
cd "$(dirname "$0")/.."
version="${WARREN_BUILD_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)}"
mkdir -p dist/out
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/data" "$work/control"

pack_ipk() { # <pkg> <arch> <depends> <description>
  size=$(du -sk "$work/data" | cut -f1)
  cat > "$work/control/control" <<CTRL
Package: $1
Version: $version
Depends: $3
Architecture: $2
Installed-Size: $((size * 1024))
Maintainer: Warren
Description: $4
CTRL
  for s in postinst prerm postrm; do
    [ ! -f "$work/control/$s" ] || chmod 0755 "$work/control/$s"
  done
  echo "2.0" > "$work/debian-binary"
  # GNU tar (CI) and bsdtar (macOS) spell root ownership differently.
  if tar --version 2>/dev/null | grep -q 'GNU tar'; then
    tarx() { tar --owner=0 --group=0 --numeric-owner --format ustar -czf "$@"; }
  else
    tarx() { tar --uid 0 --gid 0 --format ustar -czf "$@"; }
  fi
  (cd "$work/control" && tarx ../control.tar.gz ./*)
  (cd "$work/data" && tarx ../data.tar.gz ./*)
  out="dist/out/${1}_${version}_${2}.ipk"
  (cd "$work" && tarx pkg.tar.gz ./debian-binary ./control.tar.gz ./data.tar.gz)
  mv "$work/pkg.tar.gz" "$out"
  ls -l "$out"
}

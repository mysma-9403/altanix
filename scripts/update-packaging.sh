#!/usr/bin/env bash
# Fills the version and SHA-256 checksums of a published release into the
# packaging manifests (Homebrew, Scoop, winget, AUR).
#
#   scripts/update-packaging.sh v0.1.0
set -euo pipefail

version="${1:?usage: $0 vX.Y.Z}"
repo="${ALTANIX_REPO:-mysma-9403/altanix}"
plain="${version#v}"
base="https://github.com/${repo}/releases/download/${version}"
sums="$(curl -fsSL "${base}/SHA256SUMS")"

sha() { printf '%s\n' "${sums}" | grep " $1\$" | awk '{print $1}'; }

darwin_arm="$(sha altanix-darwin-arm64.tar.gz)"
darwin_amd="$(sha altanix-darwin-amd64.tar.gz)"
linux_amd="$(sha altanix-linux-amd64.tar.gz)"
linux_arm="$(sha altanix-linux-arm64.tar.gz)"
windows_amd="$(sha altanix-windows-amd64.zip)"

sed -i.bak \
  -e "s|version \".*\"|version \"${plain}\"|" \
  -e "s|releases/download/v[^/]*/|releases/download/${version}/|g" \
  -e "s|DARWIN_ARM64_SHA256|${darwin_arm}|; s|DARWIN_AMD64_SHA256|${darwin_amd}|; s|LINUX_AMD64_SHA256|${linux_amd}|; s|LINUX_ARM64_SHA256|${linux_arm}|" \
  packaging/homebrew/altanix.rb

sed -i.bak \
  -e "s|\"version\": \".*\"|\"version\": \"${plain}\"|" \
  -e "s|releases/download/v[^/]*/|releases/download/${version}/|g" \
  -e "s|WINDOWS_AMD64_SHA256|${windows_amd}|" \
  packaging/scoop/altanix.json

sed -i.bak \
  -e "s|PackageVersion: .*|PackageVersion: ${plain}|" \
  -e "s|releases/download/v[^/]*/|releases/download/${version}/|g" \
  -e "s|WINDOWS_AMD64_SHA256|${windows_amd}|" \
  packaging/winget/Altanix.Altanix.yaml

sed -i.bak \
  -e "s|^pkgver=.*|pkgver=${plain}|" \
  -e "s|LINUX_AMD64_SHA256|${linux_amd}|; s|LINUX_ARM64_SHA256|${linux_arm}|" \
  packaging/aur/PKGBUILD

rm -f packaging/*/*.bak
echo "packaging manifests updated for ${version}"

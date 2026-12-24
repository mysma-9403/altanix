#!/usr/bin/env bash
# Installs the altanix binary for the GitHub Action (or any CI).
#
# Environment:
#   ALTANIX_VERSION  ''|latest|vX.Y.Z|local   (default: derived from ACTION_REF, else latest)
#   ACTION_REF       ref the action was invoked with (v0, v0.1.0, main, <sha>)
#   ACTION_REPO      owner/name of the action repository
#   ACTION_PATH      checkout of the action (used for "local" builds)
#   ALTANIX_REPO     override the release repository (owner/name)
#   GH_TOKEN         optional token for GitHub API calls (release lookups)
set -euo pipefail

repo="${ALTANIX_REPO:-${ACTION_REPO:-mysma-9403/altanix}}"
version="${ALTANIX_VERSION:-}"
if [ -z "${version}" ]; then
  case "${ACTION_REF:-}" in
    v[0-9]*.[0-9]*.[0-9]*) version="${ACTION_REF}" ;;
    *) version="latest" ;;
  esac
fi

dest="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/altanix-bin"
mkdir -p "${dest}"

add_to_path() {
  if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$1" >> "${GITHUB_PATH}"
  fi
  export PATH="$1:${PATH}"
}

log() { echo "[altanix-install] $*"; }

build_local() {
  local src="${1}"
  if ! command -v cargo >/dev/null 2>&1; then
    log "cargo is not available; cannot build Altanix from source"
    return 1
  fi
  log "building Altanix from source in ${src} (this takes a few minutes)"
  (cd "${src}" && cargo build --release --locked)
  cp "${src}/target/release/altanix" "${dest}/altanix"
  chmod +x "${dest}/altanix"
}

if [ "${version}" = "local" ]; then
  build_local "${ACTION_PATH:-.}"
  add_to_path "${dest}"
  altanix --version
  exit 0
fi

uname_s="$(uname -s)"
uname_m="$(uname -m)"
case "${uname_s}" in
  Linux*)  os="linux" ;;
  Darwin*) os="darwin" ;;
  MINGW*|MSYS*|CYGWIN*|Windows_NT) os="windows" ;;
  *) log "unsupported operating system: ${uname_s}"; exit 1 ;;
esac
case "${uname_m}" in
  x86_64|amd64)  arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) log "unsupported architecture: ${uname_m}"; exit 1 ;;
esac

if [ "${os}" = "windows" ]; then
  asset="altanix-${os}-${arch}.zip"
else
  asset="altanix-${os}-${arch}.tar.gz"
fi

if [ "${version}" = "latest" ]; then
  base_url="https://github.com/${repo}/releases/latest/download"
else
  base_url="https://github.com/${repo}/releases/download/${version}"
fi

download() {
  curl -fsSL --retry 3 --retry-delay 2 -o "$2" "$1"
}

log "downloading ${asset} (${version}) from ${repo}"
if download "${base_url}/${asset}" "${dest}/${asset}"; then
  if download "${base_url}/SHA256SUMS" "${dest}/SHA256SUMS"; then
    expected="$(grep " ${asset}\$" "${dest}/SHA256SUMS" | awk '{print $1}' || true)"
    if [ -n "${expected}" ]; then
      if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "${dest}/${asset}" | awk '{print $1}')"
      else
        actual="$(shasum -a 256 "${dest}/${asset}" | awk '{print $1}')"
      fi
      if [ "${expected}" != "${actual}" ]; then
        log "checksum mismatch for ${asset}: expected ${expected}, got ${actual}"
        exit 1
      fi
      log "checksum verified"
    else
      log "no checksum entry for ${asset}; continuing without verification"
    fi
  else
    log "SHA256SUMS not published for this release; continuing without verification"
  fi

  if [ "${os}" = "windows" ]; then
    unzip -o -q "${dest}/${asset}" -d "${dest}"
  else
    tar -xzf "${dest}/${asset}" -C "${dest}"
    chmod +x "${dest}/altanix"
  fi
  add_to_path "${dest}"
  altanix --version
  exit 0
fi

log "no prebuilt binary available for ${os}/${arch} at ${version}; falling back to a source build"
if command -v cargo >/dev/null 2>&1; then
  if [ "${version}" = "latest" ]; then
    cargo install --locked --git "https://github.com/${repo}" altanix
  else
    cargo install --locked --git "https://github.com/${repo}" --tag "${version}" altanix
  fi
  add_to_path "${HOME}/.cargo/bin"
  altanix --version
  exit 0
fi

if [ -n "${ACTION_PATH:-}" ] && [ -f "${ACTION_PATH}/Cargo.toml" ]; then
  log "cargo missing; installing a Rust toolchain to build from the action checkout"
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
  # shellcheck disable=SC1091
  . "${HOME}/.cargo/env"
  build_local "${ACTION_PATH}"
  add_to_path "${dest}"
  altanix --version
  exit 0
fi

log "could not install Altanix: no release asset and no Rust toolchain"
exit 1

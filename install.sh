#!/usr/bin/env bash
# Installs the latest Altanix release binary.
#
#   curl -fsSL https://raw.githubusercontent.com/mysma-9403/altanix/main/install.sh | bash
#
# Options (environment variables):
#   ALTANIX_VERSION   release tag to install (default: latest)
#   ALTANIX_INSTALL_DIR  target directory (default: ~/.local/bin, or /usr/local/bin when writable and ~/.local/bin is not on PATH)
#   ALTANIX_REPO      owner/name of the GitHub repository (default: mysma-9403/altanix)
set -euo pipefail

repo="${ALTANIX_REPO:-mysma-9403/altanix}"
version="${ALTANIX_VERSION:-latest}"

log() { printf '[altanix] %s\n' "$*"; }

uname_s="$(uname -s)"
uname_m="$(uname -m)"
case "${uname_s}" in
  Linux*)  os="linux" ;;
  Darwin*) os="darwin" ;;
  MINGW*|MSYS*|CYGWIN*) os="windows" ;;
  *) log "unsupported operating system: ${uname_s}"; exit 1 ;;
esac
case "${uname_m}" in
  x86_64|amd64)  arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) log "unsupported architecture: ${uname_m}"; exit 1 ;;
esac

if [ "${os}" = "windows" ]; then
  log "on Windows use PowerShell: irm https://raw.githubusercontent.com/${repo}/main/install.ps1 | iex"
  exit 1
fi

asset="altanix-${os}-${arch}.tar.gz"
if [ "${version}" = "latest" ]; then
  base_url="https://github.com/${repo}/releases/latest/download"
else
  base_url="https://github.com/${repo}/releases/download/${version}"
fi

install_dir="${ALTANIX_INSTALL_DIR:-}"
if [ -z "${install_dir}" ]; then
  if [ -w /usr/local/bin ] && ! printf '%s' ":${PATH}:" | grep -q ":${HOME}/.local/bin:"; then
    install_dir="/usr/local/bin"
  else
    install_dir="${HOME}/.local/bin"
  fi
fi
mkdir -p "${install_dir}"

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

log "downloading ${asset} (${version}) from github.com/${repo}"
curl -fsSL --retry 3 -o "${tmp}/${asset}" "${base_url}/${asset}"
if curl -fsSL --retry 3 -o "${tmp}/SHA256SUMS" "${base_url}/SHA256SUMS" 2>/dev/null; then
  expected="$(grep " ${asset}\$" "${tmp}/SHA256SUMS" | awk '{print $1}' || true)"
  if [ -n "${expected}" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "${tmp}/${asset}" | awk '{print $1}')"
    else
      actual="$(shasum -a 256 "${tmp}/${asset}" | awk '{print $1}')"
    fi
    if [ "${expected}" != "${actual}" ]; then
      log "checksum mismatch; aborting"
      exit 1
    fi
    log "checksum verified"
  fi
fi

tar -xzf "${tmp}/${asset}" -C "${tmp}"
install -m 0755 "${tmp}/altanix" "${install_dir}/altanix"
log "installed to ${install_dir}/altanix"
if ! printf '%s' ":${PATH}:" | grep -q ":${install_dir}:"; then
  log "add ${install_dir} to your PATH, e.g.:  export PATH=\"${install_dir}:\$PATH\""
fi
"${install_dir}/altanix" --version
log "next: cd your-repo && altanix scan --local    (set GEMINI_API_KEY or LLM_BASE_URL to enable the AI review)"

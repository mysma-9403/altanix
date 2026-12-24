#!/usr/bin/env node
/**
 * altanix (npm wrapper): resolves an installed native binary or downloads the
 * matching release from GitHub, then forwards all arguments.
 *
 *   npx altanix scan --local
 */
const { spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const https = require("https");
const { execSync } = require("child_process");

const REPO = process.env.ALTANIX_REPO || "mysma-9403/altanix";
const VERSION = process.env.ALTANIX_VERSION || `v${require("../package.json").version}`;

function platformAsset() {
  const os_ = process.platform === "win32" ? "windows" : process.platform === "darwin" ? "darwin" : "linux";
  const arch = process.arch === "arm64" ? "arm64" : "amd64";
  return os_ === "windows" ? `altanix-${os_}-${arch}.zip` : `altanix-${os_}-${arch}.tar.gz`;
}

function binaryName() {
  return process.platform === "win32" ? "altanix.exe" : "altanix";
}

function existing() {
  const candidates = [
    path.join(os.homedir(), ".altanix", "bin", binaryName()),
    path.join(os.homedir(), ".cargo", "bin", binaryName()),
    path.join(os.homedir(), ".local", "bin", binaryName()),
    "/usr/local/bin/altanix",
    "/opt/homebrew/bin/altanix",
    "/usr/bin/altanix",
  ];
  return candidates.find((c) => fs.existsSync(c)) || null;
}

function download(url, dest) {
  return new Promise((resolve, reject) => {
    https
      .get(url, { headers: { "User-Agent": "altanix-npm" } }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          return download(res.headers.location, dest).then(resolve, reject);
        }
        if (res.statusCode !== 200) {
          return reject(new Error(`HTTP ${res.statusCode} for ${url}`));
        }
        const file = fs.createWriteStream(dest);
        res.pipe(file);
        file.on("finish", () => file.close(resolve));
        file.on("error", reject);
      })
      .on("error", reject);
  });
}

async function install() {
  const dir = path.join(os.homedir(), ".altanix", "bin");
  fs.mkdirSync(dir, { recursive: true });
  const asset = platformAsset();
  const url = `https://github.com/${REPO}/releases/download/${VERSION}/${asset}`;
  const archive = path.join(dir, asset);
  console.error(`[altanix] downloading ${url}`);
  await download(url, archive);
  if (asset.endsWith(".zip")) {
    execSync(`powershell -NoProfile -Command "Expand-Archive -Force -Path '${archive}' -DestinationPath '${dir}'"`, { stdio: "inherit" });
  } else {
    execSync(`tar -xzf "${archive}" -C "${dir}"`, { stdio: "inherit" });
    fs.chmodSync(path.join(dir, "altanix"), 0o755);
  }
  fs.unlinkSync(archive);
  return path.join(dir, binaryName());
}

async function main() {
  let binary = existing();
  if (!binary) {
    try {
      binary = await install();
    } catch (err) {
      console.error(`[altanix] could not download a release binary (${err.message}).`);
      console.error("[altanix] install Rust and run: cargo install --locked --git https://github.com/" + REPO + " altanix");
      process.exit(2);
    }
  }
  const result = spawnSync(binary, process.argv.slice(2), { stdio: "inherit", env: process.env });
  if (result.error) {
    console.error(`[altanix] failed to launch ${binary}: ${result.error.message}`);
    process.exit(2);
  }
  process.exit(result.status ?? 0);
}

main();

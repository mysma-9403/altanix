# typed: false
# frozen_string_literal: true

# Homebrew formula template. `scripts/update-packaging.sh vX.Y.Z` fills in the
# version and checksums from a published release; publish it in a tap such as
# github.com/mysma-9403/homebrew-tap.
class Altanix < Formula
  desc "Evidence-first code review for pull requests (deterministic analyzers + optional LLM)"
  homepage "https://github.com/mysma-9403/altanix"
  version "0.1.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mysma-9403/altanix/releases/download/v0.1.1/altanix-darwin-arm64.tar.gz"
      sha256 "DARWIN_ARM64_SHA256"
    else
      url "https://github.com/mysma-9403/altanix/releases/download/v0.1.1/altanix-darwin-amd64.tar.gz"
      sha256 "DARWIN_AMD64_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/mysma-9403/altanix/releases/download/v0.1.1/altanix-linux-arm64.tar.gz"
      sha256 "LINUX_ARM64_SHA256"
    else
      url "https://github.com/mysma-9403/altanix/releases/download/v0.1.1/altanix-linux-amd64.tar.gz"
      sha256 "LINUX_AMD64_SHA256"
    end
  end

  def install
    bin.install "altanix"
  end

  test do
    assert_match "altanix", shell_output("#{bin}/altanix --version")
  end
end

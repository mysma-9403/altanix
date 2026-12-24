# typed: false
# frozen_string_literal: true

# Homebrew formula template. `scripts/update-packaging.sh vX.Y.Z` fills in the
# version and checksums from a published release; the published copy lives in
# github.com/mysma-9403/homebrew-tap (Formula/altanix.rb).
class Altanix < Formula
  desc "Evidence-first code review for pull requests (static analyzers + optional LLM)"
  homepage "https://github.com/mysma-9403/altanix"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.3.0/altanix-darwin-arm64.tar.gz"
      sha256 "DARWIN_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.3.0/altanix-darwin-amd64.tar.gz"
      sha256 "DARWIN_AMD64_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.3.0/altanix-linux-arm64.tar.gz"
      sha256 "LINUX_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.3.0/altanix-linux-amd64.tar.gz"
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

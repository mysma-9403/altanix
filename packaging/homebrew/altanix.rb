# typed: false
# frozen_string_literal: true

# Homebrew formula template. `scripts/update-packaging.sh vX.Y.Z` fills in the
# version and checksums from a published release; the published copy lives in
# github.com/mysma-9403/homebrew-tap (Formula/altanix.rb).
class Altanix < Formula
  desc "Evidence-first code review for pull requests (deterministic analyzers + optional LLM)"
  homepage "https://github.com/mysma-9403/altanix"
  version "0.1.2"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.1.2/altanix-darwin-arm64.tar.gz"
      sha256 "64c8b23b2d90a85c2763110f634f6330ef0305be44c2e8e0df71b5934b90bd93"
    end
    on_intel do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.1.2/altanix-darwin-amd64.tar.gz"
      sha256 "c25ba7cdaad46c323129665dbc964ecfdade6bef18c3cfc4bc42cc51a7289243"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.1.2/altanix-linux-arm64.tar.gz"
      sha256 "02fa5aaf9b83c9fda0cbb5446f3c6f09a7b804a567d9e3ae07b7cffe04c8d452"
    end
    on_intel do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.1.2/altanix-linux-amd64.tar.gz"
      sha256 "8ed0214cf6696ea0ded50ce77c0148b2e4765eb0917e0fbf741acd87c9ef0538"
    end
  end

  def install
    bin.install "altanix"
  end

  test do
    assert_match "altanix", shell_output("#{bin}/altanix --version")
  end
end

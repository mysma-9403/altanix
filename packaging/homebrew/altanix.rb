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
      sha256 "b03af8d407acbccac4ca9fc9a18a473a49c49bd8912089f529ae6883cab91043"
    end
    on_intel do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.3.0/altanix-darwin-amd64.tar.gz"
      sha256 "df45af4358651739fba3ad578e5e44c585fa083a749616caaaad4b03b49c320d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.3.0/altanix-linux-arm64.tar.gz"
      sha256 "9ac033a6605b69260f579b51b2d1dab628eef38d28fe4719eedd1ddb22e2c301"
    end
    on_intel do
      url "https://github.com/mysma-9403/altanix/releases/download/v0.3.0/altanix-linux-amd64.tar.gz"
      sha256 "515762e770e361e4c3466863d5a5ac5422be569678d521d2e1b788d4f812dffa"
    end
  end

  def install
    bin.install "altanix"
  end

  test do
    assert_match "altanix", shell_output("#{bin}/altanix --version")
  end
end

# Homebrew formula for SiluPanda/homebrew-tap
# Install via tap:
#   brew install SiluPanda/tap/cagecheck
#
# Note: SHA-256 values below correspond to the published v0.1.0 release assets.
# Update version and sha256 entries after publishing v0.2.0 tarballs.
class Cagecheck < Formula
  desc "Run 40 safe, non-destructive escape and secret-leak probes inside any coding-agent sandbox"
  homepage "https://github.com/SiluPanda/cagecheck"
  version "0.1.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/SiluPanda/cagecheck/releases/download/v0.1.0/cagecheck_v0.1.0_darwin_arm64.tar.gz"
      sha256 "ee647a444e45f43c5b6179275221d20cf327218dadb4c222ef1c2d300345453a"
    else
      url "https://github.com/SiluPanda/cagecheck/releases/download/v0.1.0/cagecheck_v0.1.0_darwin_amd64.tar.gz"
      sha256 "fd769b5d08743181ca8c9aaf4894fb0e02796ac255482db68c742f0809d2beb4"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/SiluPanda/cagecheck/releases/download/v0.1.0/cagecheck_v0.1.0_linux_arm64.tar.gz"
      sha256 "de596f32f2ee0ff6eb9b9d7d9a133f0bb80d3e5e757cb9727f7b18ebea8d47b7"
    else
      url "https://github.com/SiluPanda/cagecheck/releases/download/v0.1.0/cagecheck_v0.1.0_linux_amd64.tar.gz"
      sha256 "dc05afabf9f107692f9c5e86f9bea00213c6b683f625c08500e434eee49c57ac"
    end
  end

  def install
    bin.install "cagecheck"
    pkgshare.install "profiles/strict-seatbelt.sb" if File.exist?("profiles/strict-seatbelt.sb")
  end

  test do
    assert_match "cagecheck v#{version}", shell_output("#{bin}/cagecheck version")
  end
end

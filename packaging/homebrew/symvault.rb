# typed: false
# frozen_string_literal: true

# Draft for danieljustus/homebrew-tap Cask/symvault.rb. The tap is NOT touched
# by HK1; fill in sha256 from the release checksum and open the tap PR manually
# only after the signed/notarised release asset exists.
#
# This cask replaces Formula/symvault.rb: the bare formula binary cannot satisfy
# design §4.2.6 (no wrapper bundle, no protected Keychain group).
cask "symvault" do
  version "0.26.0" # placeholder: set to the release version
  sha256 "0000000000000000000000000000000000000000000000000000000000000000" # placeholder

  url "https://github.com/danieljustus/symaira-vault/releases/download/v#{version}/Symaira-Vault-#{version}-macos.zip"
  name "Symaira Vault"
  desc "Encrypted credential vault CLI and MCP server"
  homepage "https://github.com/danieljustus/symaira-vault"

  depends_on arch: :arm64
  depends_on formula: "git" # ADR 0033: hard runtime dependency
  depends_on macos: :sonoma

  app "Symaira Vault.app"
  # Homebrew's binary link is the supported entry point; the CLI resolves its
  # own path through the symlink to the signed bundle (design §4.2.6).
  binary "#{appdir}/Symaira Vault.app/Contents/MacOS/symvault", target: "symvault"

  caveats do
    <<~EOS
      Symaira Vault installs a signed wrapper app. Use `symvault` from PATH;
      a bare/Cellar binary is not supported by the protected Keychain store.
      After the first install run `symvault helper register --confirm` once
      and approve Symaira Vault in System Settings > General > Login Items &
      Extensions. Unregistering also requires `--confirm`. Registration is
      explicit and never happens during init or migration.
      Uninstall the old formula first if it is still installed:
        brew uninstall --formula symvault
    EOS
  end
end

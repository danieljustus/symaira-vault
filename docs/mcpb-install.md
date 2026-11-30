# MCP Bundle (.mcpb) Installation

The MCP Bundle format (`.mcpb`) packages the Symaira Vault MCP server as a single distributable file for easy installation in Claude Desktop and other MCP clients.

## What is a .mcpb Bundle?

A `.mcpb` file is a ZIP archive containing:

```
bundle.mcpb
├── manifest.json       # MCP Bundle manifest (v0.3)
└── server/
    └── symvault        # Symaira Vault binary
```

The `manifest.json` declares the server metadata and how to launch it:

```json
{
  "manifest_version": "0.3",
  "name": "symvault",
  "version": "<version>",
  "description": "Secure password manager MCP server",
  "author": {"name": "danieljustus"},
  "server": {
    "type": "binary",
    "entry_point": "server/symvault",
    "mcp_config": {
      "command": "${__dirname}/server/symvault",
      "args": ["serve", "--stdio"]
    }
  }
}
```

## Downloading

Download the Linux `.mcpb` file from the
[latest release](https://github.com/danieljustus/symaira-vault/releases/latest).
The release publishes Linux bundles only:

```bash
# Linux amd64
curl -fLO https://github.com/danieljustus/symaira-vault/releases/latest/download/symvault_<version>_linux_amd64.mcpb

# Linux arm64
curl -fLO https://github.com/danieljustus/symaira-vault/releases/latest/download/symvault_<version>_linux_arm64.mcpb
```

macOS uses the signed wrapper CLI from the
[cask](../homebrew/README.md); no darwin MCPB or darwin tar.gz is published.
Install it with `brew install --cask danieljustus/tap/symvault` and point
Claude Desktop or Claude Code at the `symvault` binary on `PATH`. Windows and
Intel Macs are unsupported; no bundles are released for them.

## Installing in Claude Desktop

### macOS

No MCPB is published for macOS. Install the signed cask
(`brew install --cask danieljustus/tap/symvault`), register the helper once
with `symvault helper register --confirm`, and configure the `symvault` binary
on `PATH` in Claude Desktop's MCP configuration:

```json
{
  "mcpServers": {
    "symvault": {
      "command": "symvault",
      "args": ["serve", "--stdio"]
    }
  }
}
```

Apple Silicon is the supported macOS architecture.

### Linux

1. Create the MCP bundles directory:
   ```bash
   mkdir -p ~/.config/Claude/mcp-bundles
   ```

2. Copy the `.mcpb` file:
   ```bash
   cp symvault_*.mcpb ~/.config/Claude/mcp-bundles/
   ```

3. Restart Claude Desktop.

Windows and Intel Macs are unsupported; no bundles are released for them. macOS
uses the cask, not a downloadable MCPB.

## Verification

After installing a Linux bundle, verify it:

```bash
# Extract and inspect the bundle
unzip -q symvault_*.mcpb -d /tmp/mcpb-verify
cat /tmp/mcpb-verify/manifest.json
/tmp/mcpb-verify/server/symvault version
rm -rf /tmp/mcpb-verify
```

Check that `manifest.json` contains:
- `"manifest_version": "0.3"`
- `"server": {"type": "binary", ...}`
- `"args": ["serve", "--stdio"]`

## Using in Claude Code

Claude Code does not use the `.mcpb` bundle format directly. Instead, configure the MCP server in your `.claude.json`:

```json
{
  "mcpServers": {
    "symvault": {
      "command": "symvault",
      "args": ["serve", "--stdio"]
    }
  }
}
```

Or use the automatic config generator:

```bash
symvault agent install claude-code --config-only
```

## Building from Source

To build a Linux `.mcpb` bundle locally (macOS uses the signed cask instead):

```bash
# Build the binary
make rust-cli

# Create the .mcpb bundle (Linux amd64 or arm64)
case "$(uname -m)" in arm64|aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; esac
scripts/build-mcpb.sh --version "$(git describe --tags --always)" --os linux --arch "$arch" --binary target/release/symvault
```

The output file `dist/symvault_<version>_<os>_<arch>.mcpb` can be installed as described above.

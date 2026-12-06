#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
EDITORS_DIR="${PROJECT_ROOT}/editors"

echo "=== Building Symaira Vault Editor Plugins ==="

# Dependencies come from the committed workspace lockfile
# (editors/package-lock.json) instead of an unpinned `npm install`; the three
# workspace packages share one hoisted node_modules at editors/.
cd "${EDITORS_DIR}"
if [ ! -d "node_modules" ]; then
  echo "Installing editor workspace dependencies (npm ci)..."
  npm ci
fi

echo "Building shared MCP client..."
cd "${EDITORS_DIR}/mcp-client"
npm run build

echo "Building VS Code extension..."
cd "${EDITORS_DIR}/vscode"
npm run build

echo "Building Cursor extension..."
cd "${EDITORS_DIR}/cursor"
npm run build

echo "Verifying Neovim plugin..."
cd "${EDITORS_DIR}/nvim"
if command -v luac > /dev/null 2>&1; then
  for f in lua/symaira/*.lua; do
    luac -p "$f"
    echo "  ✓ $(basename "$f")"
  done
else
  echo "  ⚠ luac not found, skipping Lua syntax check"
fi

echo ""
echo "=== Build Complete ==="

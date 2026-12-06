#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
EDITORS_DIR="${PROJECT_ROOT}/editors"
VSCODE_DIR="${EDITORS_DIR}/vscode"

echo "=== Packaging VS Code Extension ==="

# Dependencies (including the vendored vsce) come from the committed workspace
# lockfile; `npx --no-install` then refuses to download an unpinned copy.
cd "${EDITORS_DIR}"
if [ ! -d "node_modules" ]; then
  echo "Installing editor workspace dependencies (npm ci)..."
  npm ci
fi

cd "${VSCODE_DIR}"

npm run build
npx --no-install vsce package --out "symvault-vscode-${VERSION:-1.0.0}.vsix"

echo "✓ Created: ${VSCODE_DIR}/symvault-vscode-${VERSION:-1.0.0}.vsix"

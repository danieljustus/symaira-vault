#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
EDITORS_DIR="${PROJECT_ROOT}/editors"
CURSOR_DIR="${EDITORS_DIR}/cursor"

echo "=== Packaging Cursor Extension ==="

# Dependencies (including the vendored vsce) come from the committed workspace
# lockfile; `npx --no-install` then refuses to download an unpinned copy.
cd "${EDITORS_DIR}"
if [ ! -d "node_modules" ]; then
  echo "Installing editor workspace dependencies (npm ci)..."
  npm ci
fi

cd "${CURSOR_DIR}"

npm run build
npx --no-install vsce package --out "symvault-cursor-${VERSION:-1.0.0}.vsix"

echo "✓ Created: ${CURSOR_DIR}/symvault-cursor-${VERSION:-1.0.0}.vsix"

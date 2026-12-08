#!/bin/bash
# Package one editor extension as a .vsix with the vsce version pinned in
# editors/package-lock.json.
#
# Usage: scripts/package-editor-extension.sh <vscode|cursor> [out-dir]
# The output directory defaults to OUT_DIR or a fresh temporary directory; the
# .vsix is never written into the source tree.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
EDITORS_DIR="${PROJECT_ROOT}/editors"

if [ "$#" -lt 1 ]; then
  echo "usage: $0 <vscode|cursor> [out-dir]" >&2
  exit 2
fi

NAME="$1"
OUT_DIR="${2:-${OUT_DIR:-}}"

case "${NAME}" in
  vscode) WORKSPACE="symvault-vscode" ;;
  cursor) WORKSPACE="symvault-cursor" ;;
  *)
    echo "error: unknown extension '${NAME}' (expected vscode or cursor)" >&2
    exit 2
    ;;
esac

PKG_DIR="${EDITORS_DIR}/${NAME}"
if [ ! -f "${PKG_DIR}/package.json" ]; then
  echo "error: ${PKG_DIR}/package.json not found" >&2
  exit 1
fi

# Dependencies (including the pinned @vscode/vsce) come from the committed
# workspace lockfile; `npx --no-install` then refuses to download an unpinned
# copy.
cd "${EDITORS_DIR}"
if [ ! -d node_modules ]; then
  echo "Installing editor workspace dependencies (npm ci)..."
  npm ci
fi

echo "=== Packaging ${NAME} extension ==="

# The extension imports @symaira/mcp-client at runtime, so the shared client has
# to be compiled before the extension itself.
npm run build --workspace @symaira/mcp-client --workspace "${WORKSPACE}"

VERSION="${VERSION:-$(node -p "require('${PKG_DIR}/package.json').version")}"

if [ -z "${OUT_DIR}" ]; then
  OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/symvault-vsix.XXXXXX")"
fi
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

# vsce rejects the npm workspace layout: the hoisted node_modules and the
# @symaira/mcp-client workspace link resolve outside the extension folder, which
# it reports as "invalid relative path: extension/../.gitignore". Package a
# staged copy instead: the extension output plus the runtime dependencies it
# actually needs, with the workspace link replaced by a plain directory.
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/symvault-${NAME}-stage.XXXXXX")"
cleanup() { rm -rf "${STAGE}"; }
trap cleanup EXIT

cp "${PKG_DIR}/package.json" "${STAGE}/package.json"
cp -R "${PKG_DIR}/out" "${STAGE}/out"
cp "${PROJECT_ROOT}/LICENSE" "${STAGE}/LICENSE"

mkdir -p "${STAGE}/node_modules/@symaira/mcp-client"
cp "${EDITORS_DIR}/mcp-client/package.json" "${STAGE}/node_modules/@symaira/mcp-client/package.json"
cp -R "${EDITORS_DIR}/mcp-client/out" "${STAGE}/node_modules/@symaira/mcp-client/out"
cp -R "${EDITORS_DIR}/node_modules/yaml" "${STAGE}/node_modules/yaml"

# The workspace dependency is a local link; in the staged tree the same code is
# a real directory, so point the manifest at its declared version. This keeps
# vsce's npm dependency walk inside the staged folder.
node - "${STAGE}/package.json" "${EDITORS_DIR}/mcp-client/package.json" <<'NODE'
const fs = require("fs");
const [manifestPath, clientPath] = process.argv.slice(2);
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
const client = JSON.parse(fs.readFileSync(clientPath, "utf8"));
manifest.dependencies = manifest.dependencies || {};
manifest.dependencies[client.name] = client.version;
fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
NODE

VSIX="${OUT_DIR}/symvault-${NAME}-${VERSION}.vsix"
( cd "${STAGE}" && npx --no-install --prefix "${EDITORS_DIR}" vsce package --out "${VSIX}" )

echo "Created: ${VSIX} ($(du -h "${VSIX}" | cut -f1))"

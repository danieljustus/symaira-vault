#!/bin/bash
# Package the VS Code extension. See scripts/package-editor-extension.sh.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/package-editor-extension.sh" vscode "$@"

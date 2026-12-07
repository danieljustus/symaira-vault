#!/bin/bash
# Package both editor extensions; fails if either .vsix cannot be built.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

"${SCRIPT_DIR}/package-vscode.sh"
"${SCRIPT_DIR}/package-cursor.sh"

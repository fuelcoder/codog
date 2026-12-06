#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${DESKTOP_DIR}"
echo "==> Building macOS codog.app..."
.venv/bin/pyinstaller --noconfirm --clean packaging/codog.spec

echo "==> Build complete: ${DESKTOP_DIR}/dist/codog.app"

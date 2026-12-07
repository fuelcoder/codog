#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${DESKTOP_DIR}/.." && pwd)"

VERSION="$(python3 -c "import json; print(json.load(open('${REPO_ROOT}/VERSION.json'))['display'])")"
RAW_ARCH="$(uname -m)"
if [[ "${RAW_ARCH}" == "x86_64" ]]; then
  ARCH="x64"
else
  ARCH="${RAW_ARCH}"
fi
DMG_NAME="codog-${VERSION}-macos-${ARCH}.dmg"
DIST_DIR="${DESKTOP_DIR}/dist"
APP_PATH="${DIST_DIR}/codog.app"
DMG_PATH="${DIST_DIR}/${DMG_NAME}"
STAGE_DIR="${DESKTOP_DIR}/build/dmg_stage"

cd "${DESKTOP_DIR}"
echo "==> Building macOS codog.app (${VERSION})..."
.venv/bin/pyinstaller --noconfirm --clean packaging/codog.spec

echo "==> Packaging ${DMG_NAME}..."
rm -rf "${STAGE_DIR}" "${DMG_PATH}"
mkdir -p "${STAGE_DIR}"
cp -R "${APP_PATH}" "${STAGE_DIR}/codog.app"
ln -s /Applications "${STAGE_DIR}/Applications"

hdiutil create \
  -volname "codog ${VERSION}" \
  -srcfolder "${STAGE_DIR}" \
  -ov \
  -format UDZO \
  "${DMG_PATH}"

rm -rf "${STAGE_DIR}"

echo "==> Build complete:"
echo "    App: ${APP_PATH}"
echo "    DMG: ${DMG_PATH}"

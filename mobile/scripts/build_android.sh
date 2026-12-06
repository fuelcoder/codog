#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOBILE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MOBILE_DIR}/.." && pwd)"

VERSION="$(python3 -c "import json; print(json.load(open('${REPO_ROOT}/VERSION.json'))['display'])")"
OUT_DIR="${MOBILE_DIR}/dist"
OUT_APK="${OUT_DIR}/codog-${VERSION}-android.apk"

cd "${MOBILE_DIR}"
echo "==> Building Android Release APK (${VERSION})..."
flutter build apk --release

mkdir -p "${OUT_DIR}"
cp "${MOBILE_DIR}/build/app/outputs/flutter-apk/app-release.apk" "${OUT_APK}"

echo "==> Build complete: ${OUT_APK}"
ls -lh "${OUT_APK}"

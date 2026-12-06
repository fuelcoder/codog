#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOBILE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MOBILE_DIR}/.." && pwd)"

VERSION="$(python3 -c "import json; print(json.load(open('${REPO_ROOT}/VERSION.json'))['display'])")"
OUT_DIR="${MOBILE_DIR}/dist"
OUT_IPA="${OUT_DIR}/codog-${VERSION}-ios-unsigned.ipa"
STAGE_DIR="${MOBILE_DIR}/build/ipa_stage"

cd "${MOBILE_DIR}"
echo "==> Building unsigned iOS Release app (${VERSION})..."
flutter build ios --release --no-codesign

echo "==> Packaging ${OUT_IPA}..."
rm -rf "${STAGE_DIR}" "${OUT_IPA}"
mkdir -p "${STAGE_DIR}/Payload" "${OUT_DIR}"
cp -R "${MOBILE_DIR}/build/ios/iphoneos/Runner.app" "${STAGE_DIR}/Payload/Runner.app"

(
  cd "${STAGE_DIR}"
  zip -r -q "${OUT_IPA}" Payload
)

rm -rf "${STAGE_DIR}"

echo "==> Build complete: ${OUT_IPA}"
ls -lh "${OUT_IPA}"

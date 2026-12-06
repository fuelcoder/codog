#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOBILE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MOBILE_DIR}/.." && pwd)"

echo "==> Syncing shared assets into mobile/assets..."
mkdir -p "${MOBILE_DIR}/assets/dictionaries"
cp "${REPO_ROOT}/shared/assets/codog_icon.png" "${MOBILE_DIR}/assets/codog_icon.png"
cp "${REPO_ROOT}/shared/dictionaries/disguise.json" "${MOBILE_DIR}/assets/dictionaries/disguise.json"

cd "${MOBILE_DIR}"

if [ ! -d "android" ] || [ ! -d "ios" ]; then
  echo "==> Generating native Android & iOS project folders via flutter create..."
  flutter create --platforms=android,ios --org com.codog --project-name codog_mobile .
fi

echo "==> Installing Flutter dependencies..."
flutter pub get

echo "==> Generating Android & iOS launcher icons from codog_icon.png..."
dart run flutter_launcher_icons

echo "==> Running unit tests & Python<->Flutter golden vector interoperability tests..."
flutter test

echo "==> Mobile setup complete! Run 'flutter run' to launch on an emulator or device."

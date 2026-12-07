#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${DESKTOP_DIR}/.." && pwd)"

VERSION="$(python3 -c "import json; print(json.load(open('${REPO_ROOT}/VERSION.json'))['display'])")"
RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
  x86_64|amd64)
    ARCH_TAG="x64"
    APPIMAGE_ARCH="x86_64"
    ;;
  aarch64|arm64)
    ARCH_TAG="arm64"
    APPIMAGE_ARCH="aarch64"
    ;;
  *)
    ARCH_TAG="${RAW_ARCH}"
    APPIMAGE_ARCH="${RAW_ARCH}"
    ;;
esac

DIST_DIR="${DESKTOP_DIR}/dist"
BUNDLE_DIR="${DIST_DIR}/codog"
APPDIR="${DESKTOP_DIR}/build/AppDir"
OUT_NAME="codog-${VERSION}-linux-${ARCH_TAG}.AppImage"
OUT_PATH="${DIST_DIR}/${OUT_NAME}"

cd "${DESKTOP_DIR}"
echo "==> Building Linux bundle (${VERSION}, ${APPIMAGE_ARCH})..."
uv run pyinstaller --noconfirm --clean packaging/codog.spec

echo "==> Assembling AppDir..."
rm -rf "${APPDIR}" "${OUT_PATH}"
mkdir -p "${APPDIR}/usr/bin"
cp -a "${BUNDLE_DIR}/." "${APPDIR}/usr/bin/"

if [ -f "${REPO_ROOT}/shared/assets/codog_icon.png" ]; then
  cp "${REPO_ROOT}/shared/assets/codog_icon.png" "${APPDIR}/codog.png"
  cp "${REPO_ROOT}/shared/assets/codog_icon.png" "${APPDIR}/.DirIcon"
fi

cat > "${APPDIR}/codog.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=codog
Comment=Cross-platform streaming file encryption tool
Exec=codog
Icon=codog
Categories=Utility;Security;
Terminal=false
EOF

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${0}")")"
exec "${HERE}/usr/bin/codog" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

APPIMAGETOOL="${DESKTOP_DIR}/build/appimagetool-${APPIMAGE_ARCH}.AppImage"
if command -v appimagetool >/dev/null 2>&1; then
  APPIMAGETOOL="$(command -v appimagetool)"
elif [ ! -x "${APPIMAGETOOL}" ]; then
  echo "==> Downloading appimagetool (${APPIMAGE_ARCH})..."
  curl -fL "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${APPIMAGE_ARCH}.AppImage" \
    -o "${APPIMAGETOOL}"
  chmod +x "${APPIMAGETOOL}"
fi

echo "==> Packaging ${OUT_NAME}..."
ARCH="${APPIMAGE_ARCH}" APPIMAGE_EXTRACT_AND_RUN=1 "${APPIMAGETOOL}" "${APPDIR}" "${OUT_PATH}"
chmod +x "${OUT_PATH}"

echo "==> Build complete: ${OUT_PATH}"

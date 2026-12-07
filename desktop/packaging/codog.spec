# -*- mode: python ; coding: utf-8 -*-
"""Unified PyInstaller spec for building macOS codog.app, Windows codog.exe, and Linux bundle."""

import sys
from pathlib import Path

SPEC_DIR = Path(SPECPATH).resolve()
DESKTOP_DIR = SPEC_DIR.parent
REPO_ROOT = DESKTOP_DIR.parent
SHARED_DICTS_DIR = REPO_ROOT / "shared" / "dictionaries"
SHARED_ASSETS_DIR = REPO_ROOT / "shared" / "assets"

datas = [
    (str(p), "dictionaries")
    for p in sorted(SHARED_DICTS_DIR.glob("*.json"))
]
if (SHARED_ASSETS_DIR / "codog_icon.png").is_file():
    datas.append((str(SHARED_ASSETS_DIR / "codog_icon.png"), "assets"))

mac_icon = SHARED_ASSETS_DIR / "codog_icon.icns"
win_icon = SHARED_ASSETS_DIR / "codog_icon.ico"

excludes = [
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtSql",
    "PySide6.QtNetwork",
    "PySide6.QtTest",
    "PySide6.QtPdf",
    "PySide6.QtBluetooth",
    "PySide6.QtNfc",
    "PySide6.QtPositioning",
    "PySide6.QtSensors",
    "PySide6.QtSerialPort",
    "PySide6.QtWebSockets",
    "PySide6.QtXml",
    "tkinter",
]

a = Analysis(
    [str(SPEC_DIR / "launcher.py")],
    pathex=[str(DESKTOP_DIR / "src")],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "cryptography.hazmat.primitives.kdf.argon2",
        "cryptography.hazmat.primitives.ciphers.aead",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)

pyz = PYZ(a.pure)

if sys.platform == "darwin":
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="codog",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=False,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        name="codog",
    )
    app = BUNDLE(
        coll,
        name="codog.app",
        icon=str(mac_icon) if mac_icon.is_file() else None,
        bundle_identifier="com.codog.desktop",
        info_plist={
            "CFBundleName": "codog",
            "CFBundleDisplayName": "codog",
            "CFBundleShortVersionString": "beta.2",
            "CFBundleVersion": "2",
            "NSHighResolutionCapable": True,
        },
    )
elif sys.platform.startswith("linux"):
    # Linux onedir bundle (dist/codog/) for fast-starting AppImage packaging
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="codog",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=False,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        name="codog",
    )
else:
    # Windows single-file executable (dist/codog.exe)
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="codog",
        icon=str(win_icon) if win_icon.is_file() else None,
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=True,
        console=False,
    )

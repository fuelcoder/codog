"""Soft pastel rounded Qt 6 theme, icon helpers, and OS utilities for codog desktop."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPixmap
from PySide6.QtWidgets import QGraphicsDropShadowEffect, QWidget

APP_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #EEF6FD;
    color: #24384E;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Rounded", "SF Pro Text",
                 "PingFang SC", "Microsoft YaHei UI", "Segoe UI",
                 "Noto Sans CJK SC", "WenQuanYi Micro Hei", sans-serif;
    font-size: 13px;
}

QFrame#sidebar {
    background-color: #F9FCFF;
    border-right: 1px solid #DDEBF7;
}

QLabel#brandTitle {
    color: #1B2D42;
    font-size: 21px;
    font-weight: 800;
    letter-spacing: 0.4px;
    background-color: transparent;
}

QLabel#brandSubtitle {
    color: #748CA4;
    font-size: 11px;
    background-color: transparent;
}

QPushButton#navBtn {
    text-align: left;
    padding: 11px 16px;
    border-radius: 14px;
    border: 1px solid transparent;
    background-color: transparent;
    color: #556C84;
    font-size: 13.5px;
    font-weight: 600;
}

QPushButton#navBtn:hover {
    background-color: #EAF3FC;
    color: #24384E;
}

QPushButton#navBtn[active="true"] {
    background-color: #3B8CEB;
    border: 1px solid #3080DF;
    color: #FFFFFF;
    font-weight: 700;
}

QFrame#card {
    background-color: #FFFFFF;
    border: 1px solid #DFECF8;
    border-radius: 18px;
}

QFrame#subCard {
    background-color: #F4F9FE;
    border: 1px solid #DAEAF9;
    border-radius: 14px;
}

QFrame#segmentTray {
    background-color: #EAF3FC;
    border: 1px solid #D9E8F7;
    border-radius: 14px;
}

QPushButton#segmentBtn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 10px;
    padding: 7px 16px;
    color: #5C738A;
    font-size: 13px;
    font-weight: 600;
}

QPushButton#segmentBtn:hover {
    color: #24384E;
    background-color: rgba(255, 255, 255, 0.55);
}

QPushButton#segmentBtn[selected="true"] {
    background-color: #FFFFFF;
    border: 1px solid #CFE2F6;
    color: #2572D8;
    font-weight: 700;
}

QLabel#pageTitle {
    color: #1B2D42;
    font-size: 22px;
    font-weight: 800;
    background-color: transparent;
}

QLabel#cardTitle {
    color: #24384E;
    font-size: 14.5px;
    font-weight: 700;
    background-color: transparent;
}

QLabel#mutedText {
    color: #6B8299;
    font-size: 12px;
    background-color: transparent;
}

QLabel#badgeInfo {
    background-color: #EBF4FF;
    color: #2167C5;
    border: 1px solid #CDE2FB;
    border-radius: 11px;
    padding: 8px 12px;
    font-size: 12px;
    font-weight: 600;
}

QLabel#badgeSuccess {
    background-color: #ECFDF5;
    color: #047857;
    border: 1px solid #BCEFD9;
    border-radius: 12px;
    padding: 10px 14px;
    font-size: 12.5px;
    font-weight: 500;
}

QLabel#badgeError {
    background-color: #FEF2F2;
    color: #B91C1C;
    border: 1px solid #FECACA;
    border-radius: 12px;
    padding: 10px 14px;
    font-size: 12.5px;
    font-weight: 500;
}

QFrame#dropZone {
    background-color: #F6FAFF;
    border: 2px dashed #9AC6F5;
    border-radius: 16px;
}

QFrame#dropZone:hover {
    background-color: #EEF6FF;
    border: 2px dashed #5AA3F5;
}

QFrame#dropZone[dragging="true"] {
    background-color: #E3F0FF;
    border: 2px dashed #3B8CEB;
}

QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QListWidget {
    background-color: #F7FBFF;
    border: 1.5px solid #D7E6F5;
    border-radius: 12px;
    padding: 8px 12px;
    color: #1E3248;
    selection-background-color: #3B8CEB;
    selection-color: #FFFFFF;
}

QLineEdit:hover, QComboBox:hover, QSpinBox:hover, QPlainTextEdit:hover {
    border: 1.5px solid #B5D2F1;
    background-color: #FFFFFF;
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus, QListWidget:focus {
    border: 1.5px solid #3B8CEB;
    background-color: #FFFFFF;
}

QListWidget {
    padding: 6px;
}

QListWidget::item {
    padding: 8px 10px;
    border-radius: 9px;
    color: #2C4157;
}

QListWidget::item:hover {
    background-color: #EAF3FC;
}

QListWidget::item:selected {
    background-color: #3B8CEB;
    color: #FFFFFF;
    font-weight: 600;
}

QComboBox {
    padding-right: 30px;
}

QComboBox::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 28px;
    border: none;
    background-color: transparent;
}

QComboBox::down-arrow {
    image: none;
    border: none;
    width: 0px;
    height: 0px;
}

QComboBox QAbstractItemView {
    background-color: #FFFFFF;
    border: 1px solid #D4E4F4;
    border-radius: 10px;
    padding: 4px;
    selection-background-color: #EAF3FC;
    selection-color: #1E3248;
}

QPushButton {
    background-color: #F1F7FD;
    color: #2B425B;
    border: 1px solid #D4E4F4;
    border-radius: 11px;
    padding: 7px 14px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #E4F0FB;
    border-color: #B7D3F0;
}

QPushButton:pressed {
    background-color: #D7E8F9;
}

QPushButton:disabled {
    background-color: #F4F7FA;
    color: #A0B3C6;
    border-color: #E3ECF5;
}

QPushButton#primaryBtn {
    background-color: #3B8CEB;
    border: 1px solid #2D7FE0;
    color: #FFFFFF;
    font-size: 14px;
    font-weight: 700;
    padding: 11px 26px;
    border-radius: 15px;
}

QPushButton#primaryBtn:hover {
    background-color: #2B7EE0;
}

QPushButton#primaryBtn:pressed {
    background-color: #216ECC;
}

QPushButton#primaryBtn:disabled {
    background-color: #A9CCF5;
    border-color: #9DC4F2;
    color: #F5FAFF;
}

QPushButton#softAccentBtn {
    background-color: #EAF4FF;
    border: 1px solid #C6DFFA;
    color: #236FD0;
    border-radius: 11px;
    padding: 7px 14px;
    font-weight: 600;
}

QPushButton#softAccentBtn:hover {
    background-color: #DCECFD;
}

QPushButton#dangerBtn {
    background-color: #FEF2F2;
    border: 1px solid #FECACA;
    color: #DC2626;
    border-radius: 12px;
    padding: 8px 16px;
    font-weight: 600;
}

QPushButton#dangerBtn:hover {
    background-color: #FEE2E2;
}

QPushButton#chipBtn {
    background-color: #F1F7FE;
    border: 1px solid #D5E5F6;
    border-radius: 13px;
    padding: 5px 12px;
    font-size: 12px;
    font-weight: 600;
    color: #3E5872;
}

QPushButton#chipBtn:hover {
    background-color: #3B8CEB;
    border-color: #3B8CEB;
    color: #FFFFFF;
}

QCheckBox, QRadioButton {
    spacing: 8px;
    color: #2C4157;
    background-color: transparent;
    font-weight: 500;
}

QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border-radius: 6px;
    border: 1.5px solid #B6CFE9;
    background-color: #F7FBFF;
}

QCheckBox::indicator:hover {
    border-color: #3B8CEB;
}

QCheckBox::indicator:checked {
    background-color: #3B8CEB;
    border-color: #3B8CEB;
}

QProgressBar {
    background-color: #E7F1FC;
    border: none;
    border-radius: 9px;
    height: 18px;
    text-align: center;
    color: #1F354D;
    font-size: 11.5px;
    font-weight: 700;
}

QProgressBar::chunk {
    background-color: #3B8CEB;
    border-radius: 9px;
}

QScrollArea {
    border: none;
    background-color: transparent;
}

QScrollArea > QWidget > QWidget {
    background-color: #EEF6FD;
}

QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 4px 2px 4px 2px;
}

QScrollBar::handle:vertical {
    background: #C6DAEE;
    border-radius: 4px;
    min-height: 28px;
}

QScrollBar::handle:vertical:hover {
    background: #9CC0E4;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

QDialog {
    background-color: #F6FAFE;
}
"""


def resolve_asset_path(filename: str) -> Path | None:
    """Locate a shared asset file in dev mode or PyInstaller frozen bundles."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "assets" / filename
        if bundled.is_file():
            return bundled

    repo_asset = Path(__file__).resolve().parents[4] / "shared" / "assets" / filename
    if repo_asset.is_file():
        return repo_asset
    return None


def load_rounded_pixmap(filename: str, size: int, radius_ratio: float = 0.28) -> QPixmap:
    """Load an asset pixmap clipped cleanly to a rounded square / squircle."""
    path = resolve_asset_path(filename)
    if path is None:
        return QPixmap()
    src = QPixmap(str(path))
    if src.isNull():
        return QPixmap()

    dpr = 2
    px = size * dpr
    scaled = src.scaled(
        px,
        px,
        Qt.AspectRatioMode.KeepAspectRatioByExpanding,
        Qt.TransformationMode.SmoothTransformation,
    )
    out = QPixmap(px, px)
    out.fill(Qt.GlobalColor.transparent)

    painter = QPainter(out)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    rect = QRectF(0, 0, px, px)
    path_clip = QPainterPath()
    radius = px * radius_ratio
    path_clip.addRoundedRect(rect, radius, radius)
    painter.setClipPath(path_clip)
    painter.drawPixmap(0, 0, scaled)
    painter.end()

    out.setDevicePixelRatio(dpr)
    return out


def load_app_icon() -> QIcon:
    """Return the rounded codog QIcon for the application window."""
    pix = load_rounded_pixmap("codog_icon.png", 128, radius_ratio=0.24)
    return QIcon(pix) if not pix.isNull() else QIcon()


def apply_card_shadow(widget: QWidget) -> None:
    """Apply a soft pastel elevation shadow to a rounded card."""
    shadow = QGraphicsDropShadowEffect(widget)
    shadow.setBlurRadius(24)
    shadow.setOffset(0, 5)
    shadow.setColor(QColor(46, 98, 152, 24))
    widget.setGraphicsEffect(shadow)


def format_bytes(size: int) -> str:
    """Format byte size into a human-readable string."""
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    val = float(size)
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{size} B"


def reveal_in_file_manager(path: Path) -> None:
    """Open the containing folder and highlight the file in macOS Finder / Windows Explorer."""
    target = Path(path)
    try:
        if sys.platform == "darwin":
            subprocess.Popen(["open", "-R", str(target)])
        elif sys.platform == "win32":
            subprocess.Popen(["explorer", f"/select,{target}"])
        else:
            subprocess.Popen(["xdg-open", str(target.parent)])
    except OSError:
        pass

"""Entry point for codog desktop GUI application."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from .ui.main_window import MainWindow
from .ui.theme import APP_STYLESHEET, load_app_icon


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("codog")
    app.setOrganizationName("codog")
    app.setStyleSheet(APP_STYLESHEET)

    icon = load_app_icon()
    if not icon.isNull():
        app.setWindowIcon(icon)

    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

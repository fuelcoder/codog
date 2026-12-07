"""Main application window for codog desktop featuring the codog mascot avatar."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .. import __version__
from ..storage import DictionaryStore
from .decrypt_page import DecryptPage
from .dict_page import DictionaryPage
from .encrypt_page import EncryptPage
from .theme import load_app_icon
from .widgets import RoundedAvatarWidget


class MainWindow(QMainWindow):
    """Soft pastel desktop main window with rounded sidebar navigation."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("codog")
        self.resize(1020, 780)
        self.setMinimumSize(860, 640)

        icon = load_app_icon()
        if not icon.isNull():
            self.setWindowIcon(icon)

        self._dict_store = DictionaryStore()

        central = QWidget()
        self.setCentralWidget(central)
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(236)
        side_lay = QVBoxLayout(sidebar)
        side_lay.setContentsMargins(14, 24, 14, 20)
        side_lay.setSpacing(8)

        # Brand Header with rounded puppy mascot icon
        brand_card = QFrame()
        brand_card.setObjectName("subCard")
        brand_lay = QHBoxLayout(brand_card)
        brand_lay.setContentsMargins(10, 10, 10, 10)
        brand_lay.setSpacing(10)

        avatar = RoundedAvatarWidget(size=52)
        brand_lay.addWidget(avatar)

        brand_text = QVBoxLayout()
        brand_text.setSpacing(2)
        brand_text.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        brand = QLabel("codog")
        brand.setObjectName("brandTitle")
        brand_sub = QLabel(f"{__version__} · @solomon")
        brand_sub.setObjectName("brandSubtitle")
        brand_sub.setWordWrap(True)
        brand_text.addWidget(brand)
        brand_text.addWidget(brand_sub)
        brand_lay.addLayout(brand_text, 1)

        side_lay.addWidget(brand_card)
        side_lay.addSpacing(14)

        self._nav_buttons: list[QPushButton] = []
        nav_items = [
            ("加密文件", 0),
            ("解密文件", 1),
            ("字典", 2),
        ]
        for text, idx in nav_items:
            btn = QPushButton(text)
            btn.setObjectName("navBtn")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, i=idx: self._switch_page(i))
            side_lay.addWidget(btn)
            self._nav_buttons.append(btn)

        side_lay.addStretch()

        layout.addWidget(sidebar)

        # Pages
        self._stack = QStackedWidget()
        self._encrypt_page = EncryptPage(self._dict_store)
        self._decrypt_page = DecryptPage()
        self._dict_page = DictionaryPage(self._dict_store)
        self._dict_page.dictionaries_changed.connect(self._encrypt_page.refresh_dictionaries)

        self._stack.addWidget(self._encrypt_page)
        self._stack.addWidget(self._decrypt_page)
        self._stack.addWidget(self._dict_page)
        layout.addWidget(self._stack, 1)

        self._switch_page(0)

    def _switch_page(self, index: int) -> None:
        self._stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", i == index)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

"""Reusable rounded pastel PySide6 widgets for codog desktop."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import (
    QColor,
    QDragEnterEvent,
    QDragLeaveEvent,
    QDropEvent,
    QPainter,
    QPainterPath,
    QPen,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..core.naming import evaluate_key_strength, generate_random_key
from .theme import format_bytes, load_rounded_pixmap


class SmoothCheckBox(QCheckBox):
    """Anti-aliased rounded checkbox with a crisp vector white checkmark."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def paintEvent(self, event) -> None:  # noqa: ANN001
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        box_size = 18.0
        y = (self.height() - box_size) / 2.0
        box_rect = QRectF(1.0, y, box_size, box_size)

        if self.isChecked():
            painter.setBrush(QColor("#3B8CEB"))
            painter.setPen(QPen(QColor("#2D7FE0"), 1.2))
            painter.drawRoundedRect(box_rect, 6.0, 6.0)

            pen = QPen(QColor("#FFFFFF"), 2.1)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)
            path = QPainterPath()
            path.moveTo(QPointF(box_rect.left() + 4.5, box_rect.top() + 9.2))
            path.lineTo(QPointF(box_rect.left() + 7.8, box_rect.top() + 12.6))
            path.lineTo(QPointF(box_rect.left() + 13.8, box_rect.top() + 5.8))
            painter.drawPath(path)
        else:
            painter.setBrush(QColor("#F7FBFF"))
            painter.setPen(QPen(QColor("#B6CFE9"), 1.5))
            painter.drawRoundedRect(box_rect, 6.0, 6.0)

        painter.setPen(QColor("#2C4157"))
        text_rect = QRectF(box_size + 9.0, 0.0, self.width() - box_size - 10.0, float(self.height()))
        painter.drawText(
            text_rect,
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            self.text(),
        )
        painter.end()


class SmoothComboBox(QComboBox):
    """Rounded QComboBox with an anti-aliased vector chevron arrow."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def paintEvent(self, event) -> None:  # noqa: ANN001
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        pen = QPen(QColor("#4A7BB5"), 1.8)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        cx = self.width() - 15.0
        cy = self.height() / 2.0
        path = QPainterPath()
        path.moveTo(QPointF(cx - 4.2, cy - 2.0))
        path.lineTo(QPointF(cx, cy + 2.4))
        path.lineTo(QPointF(cx + 4.2, cy - 2.0))
        painter.drawPath(path)
        painter.end()


class RoundedAvatarWidget(QLabel):
    """Displays the rounded codog mascot avatar cleanly."""

    def __init__(self, size: int = 58, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setStyleSheet(
            f"background-color: #D7ECFA; border-radius: {int(size * 0.28)}px; "
            "border: 2px solid #FFFFFF;"
        )
        pix = load_rounded_pixmap("codog_icon.png", size - 4, radius_ratio=0.26)
        if not pix.isNull():
            self.setPixmap(pix)


class SegmentedControl(QFrame):
    """iOS/macOS-style pill segmented toggle control."""

    current_changed = Signal(str)

    def __init__(
        self,
        options: Sequence[tuple[str, str]],
        *,
        initial_value: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("segmentTray")
        self._buttons: dict[str, QPushButton] = {}
        self._current: str = ""

        layout = QHBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        for value, label in options:
            btn = QPushButton(label)
            btn.setObjectName("segmentBtn")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, v=value: self.set_value(v))
            layout.addWidget(btn, 1)
            self._buttons[value] = btn

        default_val = initial_value if initial_value in self._buttons else options[0][0]
        self.set_value(default_val, emit=False)

    @property
    def value(self) -> str:
        return self._current

    def set_value(self, value: str, *, emit: bool = True) -> None:
        if value not in self._buttons or value == self._current:
            return
        self._current = value
        for val, btn in self._buttons.items():
            btn.setProperty("selected", val == value)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if emit:
            self.current_changed.emit(value)


class DropZoneWidget(QFrame):
    """Cozy rounded clickable & drag-and-drop file selector."""

    file_selected = Signal(str)

    def __init__(self, placeholder: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("dropZone")
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._placeholder = placeholder
        self._current_path: Path | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 22, 20, 22)
        layout.setSpacing(6)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._pill_lbl = QLabel("选择或拖入文件")
        self._pill_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._pill_lbl.setStyleSheet(
            "background-color: #E3F0FD; color: #2672D9; border-radius: 12px; "
            "padding: 4px 14px; font-size: 11.5px; font-weight: 700;"
        )
        self._pill_lbl.setFixedHeight(24)

        pill_wrap = QHBoxLayout()
        pill_wrap.addStretch()
        pill_wrap.addWidget(self._pill_lbl)
        pill_wrap.addStretch()
        layout.addLayout(pill_wrap)

        self._title_lbl = QLabel(placeholder)
        self._title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._title_lbl.setStyleSheet(
            "font-size: 14.5px; font-weight: 700; color: #1F3247; background: transparent;"
        )

        layout.addWidget(self._title_lbl)

    @property
    def current_path(self) -> Path | None:
        return self._current_path

    def set_file(self, path: str | Path | None) -> None:
        if not path:
            self._current_path = None
            self._pill_lbl.setText("选择或拖入文件")
            self._title_lbl.setText(self._placeholder)
            return

        p = Path(path)
        if not p.is_file():
            return
        self._current_path = p
        size_str = format_bytes(p.stat().st_size)
        self._pill_lbl.setText(f"已选文件 · {size_str}")
        self._title_lbl.setText(p.name)
        self.file_selected.emit(str(p))

    def mousePressEvent(self, event) -> None:  # noqa: ANN001
        if event.button() == Qt.MouseButton.LeftButton:
            file_path, _ = QFileDialog.getOpenFileName(
                self,
                "选择文件",
                str(self._current_path.parent) if self._current_path else "",
                "所有文件 (*)",
            )
            if file_path:
                self.set_file(file_path)
        super().mousePressEvent(event)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls and Path(urls[0].toLocalFile()).is_file():
                event.acceptProposedAction()
                self.setProperty("dragging", True)
                self.style().unpolish(self)
                self.style().polish(self)
                return
        event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:
        self.setProperty("dragging", False)
        self.style().unpolish(self)
        self.style().polish(self)
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        self.setProperty("dragging", False)
        self.style().unpolish(self)
        self.style().polish(self)
        urls = event.mimeData().urls()
        if urls:
            local_file = urls[0].toLocalFile()
            if Path(local_file).is_file():
                self.set_file(local_file)
                event.acceptProposedAction()


class KeyRowWidget(QWidget):
    """Single rounded key input row with show/hide, random generator, strength pill, and remove."""

    removed = Signal(object)
    changed = Signal()

    def __init__(
        self,
        index: int,
        *,
        label_text: str | None = None,
        show_strength: bool = True,
        show_generator: bool = True,
        removable: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._show_strength = show_strength
        self.setStyleSheet("background-color: transparent;")

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        self._label = QLabel(label_text or f"密钥 {index}")
        self._label.setFixedWidth(56)
        self._label.setObjectName("mutedText")
        layout.addWidget(self._label)

        self._input = QLineEdit()
        self._input.setEchoMode(QLineEdit.EchoMode.Password)
        self._input.setPlaceholderText("输入密钥（支持中英文、数字与符号）")
        self._input.textChanged.connect(self._on_text_changed)
        layout.addWidget(self._input, 1)

        self._strength_lbl = QLabel("")
        self._strength_lbl.setFixedWidth(88)
        self._strength_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        if show_strength:
            layout.addWidget(self._strength_lbl)
        else:
            self._strength_lbl.hide()

        self._toggle_btn = QPushButton("显示")
        self._toggle_btn.setFixedWidth(56)
        self._toggle_btn.setCheckable(True)
        self._toggle_btn.toggled.connect(self._on_toggle_visibility)
        layout.addWidget(self._toggle_btn)

        if show_generator:
            self._gen_btn = QPushButton("随机")
            self._gen_btn.setObjectName("softAccentBtn")
            self._gen_btn.setFixedWidth(56)
            self._gen_btn.setToolTip("一键生成 20 位高熵随机密钥")
            self._gen_btn.clicked.connect(self._on_generate)
            layout.addWidget(self._gen_btn)

        self._remove_btn = QPushButton("✕")
        self._remove_btn.setFixedWidth(36)
        self._remove_btn.setToolTip("移除此密钥")
        self._remove_btn.clicked.connect(lambda: self.removed.emit(self))
        self._remove_btn.setVisible(removable)
        layout.addWidget(self._remove_btn)

        self._on_text_changed("")

    def set_index(self, index: int, *, custom_label: str | None = None) -> None:
        self._label.setText(custom_label or f"密钥 {index}")

    def set_removable(self, removable: bool) -> None:
        self._remove_btn.setVisible(removable)

    def key_text(self) -> str:
        return self._input.text()

    def set_key_text(self, text: str) -> None:
        self._input.setText(text)

    def clear_key(self) -> None:
        self._input.clear()

    def _on_toggle_visibility(self, visible: bool) -> None:
        self._input.setEchoMode(
            QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        )
        self._toggle_btn.setText("隐藏" if visible else "显示")

    def _on_generate(self) -> None:
        self._input.setText(generate_random_key(20))
        self._toggle_btn.setChecked(True)

    def _on_text_changed(self, text: str) -> None:
        if self._show_strength:
            score, label = evaluate_key_strength(text)
            styles = {
                0: "color: #8EA2B6; background: #F1F6FB; border-radius: 9px; padding: 3px 6px;",
                1: "color: #DC2626; background: #FEF2F2; border-radius: 9px; padding: 3px 6px;",
                2: "color: #D97706; background: #FFFBEB; border-radius: 9px; padding: 3px 6px;",
                3: "color: #16A34A; background: #F0FDF4; border-radius: 9px; padding: 3px 6px;",
                4: "color: #059669; background: #ECFDF5; border-radius: 9px; padding: 3px 6px;",
            }
            self._strength_lbl.setText(label)
            self._strength_lbl.setStyleSheet(
                f"{styles[score]} font-size: 11px; font-weight: 700;"
            )
        self.changed.emit()

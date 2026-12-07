"""Dictionary management page for codog desktop with rounded pastel UI."""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..core import DictionaryData
from ..storage import DictionaryStore
from .theme import apply_card_shadow


class CreateDictionaryDialog(QDialog):
    """Modal dialog to create a custom user dictionary."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("新建自定义词库")
        self.resize(430, 430)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(10)

        layout.addWidget(QLabel("词库名称："))
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("例如：我的项目代号词库")
        layout.addWidget(self.name_edit)

        layout.addWidget(QLabel("词条列表（每行一个词，支持中英文）："))
        self.words_edit = QPlainTextEdit()
        self.words_edit.setPlaceholderText("nebula\nhorizon\n星辰\n清风\n...")
        layout.addWidget(self.words_edit, 1)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class _WordItemWidget(QWidget):
    """Compact word row with a trailing × delete button."""

    delete_clicked = Signal(str)

    def __init__(self, word: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setStyleSheet("background: transparent;")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(8)
        layout.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        lbl = QLabel(word)
        lbl.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        lbl.setStyleSheet("color: #24384E; font-size: 13px; background: transparent;")
        layout.addWidget(lbl, 1)

        del_btn = QPushButton("×")
        del_btn.setFixedSize(26, 26)
        del_btn.setToolTip("删除词条")
        del_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        del_btn.setStyleSheet(
            "QPushButton { background: transparent; border: none; color: #8FA3B8; "
            "font-size: 16px; font-weight: 700; border-radius: 13px; padding: 0px; }"
            "QPushButton:hover { background: #FEE2E2; color: #DC2626; }"
        )
        del_btn.clicked.connect(lambda: self.delete_clicked.emit(word))
        layout.addWidget(del_btn, 0, Qt.AlignmentFlag.AlignVCenter)


class DictionaryPage(QWidget):
    """Browse built-in dictionaries and import/create/delete custom dictionaries."""

    dictionaries_changed = Signal()

    def __init__(self, dict_store: DictionaryStore, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._store = dict_store
        self._dictionaries: list[DictionaryData] = []
        self._current: DictionaryData | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 22, 28, 28)
        root.setSpacing(16)

        header_box = QVBoxLayout()
        header_box.setSpacing(4)
        title = QLabel("命名字典管理")
        title.setObjectName("pageTitle")
        header_box.addWidget(title)
        root.addLayout(header_box)

        # Toolbar
        bar = QHBoxLayout()
        bar.setSpacing(10)
        import_btn = QPushButton("导入词库 (.txt / .json)")
        import_btn.setObjectName("primaryBtn")
        import_btn.clicked.connect(self._import_dict)
        bar.addWidget(import_btn)

        create_btn = QPushButton("+ 新建自定义词库")
        create_btn.setObjectName("softAccentBtn")
        create_btn.clicked.connect(self._create_dict)
        bar.addWidget(create_btn)

        self._delete_btn = QPushButton("删除选中词库")
        self._delete_btn.setObjectName("dangerBtn")
        self._delete_btn.setEnabled(False)
        self._delete_btn.clicked.connect(self._delete_dict)
        bar.addWidget(self._delete_btn)
        bar.addStretch()
        root.addLayout(bar)

        # Split content
        content = QHBoxLayout()
        content.setSpacing(16)

        left_card = QFrame()
        left_card.setObjectName("card")
        apply_card_shadow(left_card)
        left_card.setFixedWidth(265)
        left_lay = QVBoxLayout(left_card)
        left_lay.setContentsMargins(16, 16, 16, 16)
        left_lay.setSpacing(10)
        left_lbl = QLabel("可用词库")
        left_lbl.setObjectName("cardTitle")
        left_lay.addWidget(left_lbl)

        self._dict_list = QListWidget()
        self._dict_list.currentRowChanged.connect(self._on_select_dict)
        left_lay.addWidget(self._dict_list, 1)
        content.addWidget(left_card)

        right_card = QFrame()
        right_card.setObjectName("card")
        apply_card_shadow(right_card)
        right_lay = QVBoxLayout(right_card)
        right_lay.setContentsMargins(18, 16, 18, 16)
        right_lay.setSpacing(12)

        detail_header = QHBoxLayout()
        self._detail_title = QLabel("请选择词库")
        self._detail_title.setObjectName("cardTitle")
        detail_header.addWidget(self._detail_title, 1)

        self._add_word_btn = QPushButton("+")
        self._add_word_btn.setObjectName("softAccentBtn")
        self._add_word_btn.setFixedSize(34, 34)
        self._add_word_btn.setToolTip("添加词条")
        self._add_word_btn.setStyleSheet("font-size: 18px; font-weight: 700; padding: 0px;")
        self._add_word_btn.clicked.connect(self._add_word_dialog)
        detail_header.addWidget(self._add_word_btn)
        right_lay.addLayout(detail_header)

        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText("筛选词库中的词条...")
        self._search_edit.textChanged.connect(self._refresh_word_list)
        right_lay.addWidget(self._search_edit)

        self._words_list = QListWidget()
        self._words_list.setStyleSheet(
            "QListWidget::item { padding: 0px 2px; border-radius: 9px; }"
        )
        right_lay.addWidget(self._words_list, 1)

        content.addWidget(right_card, 1)
        root.addLayout(content, 1)

        self.reload()

    def reload(self, *, select_id: str | None = None) -> None:
        target_id = select_id or (self._current.id if self._current is not None else None)
        self._dictionaries = self._store.list_dictionaries()
        self._dict_list.clear()
        restore_row = 0
        for idx, d in enumerate(self._dictionaries):
            tag = "内置" if d.is_builtin else "自定义"
            self._dict_list.addItem(f"{d.name} ({len(d.all_words)}词) [{tag}]")
            if d.id == target_id:
                restore_row = idx
        if self._dictionaries:
            self._dict_list.setCurrentRow(restore_row)
        else:
            self._on_select_dict(-1)

    def _on_select_dict(self, row: int) -> None:
        if not (0 <= row < len(self._dictionaries)):
            self._current = None
            self._delete_btn.setEnabled(False)
            self._add_word_btn.setEnabled(False)
            self._detail_title.setText("暂无词库")
            self._words_list.clear()
            return
        d = self._dictionaries[row]
        self._current = d
        self._delete_btn.setEnabled(True)
        self._add_word_btn.setEnabled(True)
        self._detail_title.setText(f"{d.name}  ({len(d.all_words)} 个词条)")
        self._refresh_word_list()

    def _refresh_word_list(self) -> None:
        self._words_list.clear()
        if self._current is None:
            return
        kw = self._search_edit.text().strip().lower()
        for w in self._current.all_words:
            if not kw or kw in w.lower():
                item = QListWidgetItem(self._words_list)
                item.setSizeHint(QSize(0, 42))
                row_widget = _WordItemWidget(w)
                row_widget.delete_clicked.connect(self._remove_word)
                self._words_list.setItemWidget(item, row_widget)

    def _add_word_dialog(self) -> None:
        if self._current is None:
            return
        word, ok = QInputDialog.getText(self, "添加词条", "输入新词条：")
        if not ok or not word.strip():
            return
        dict_id = self._current.id
        try:
            self._store.add_word(dict_id, word.strip())
            self.reload(select_id=dict_id)
            self.dictionaries_changed.emit()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "添加失败", str(exc))

    def _remove_word(self, word: str) -> None:
        if self._current is None:
            return
        dict_id = self._current.id
        try:
            self._store.remove_word(dict_id, word)
            self.reload(select_id=dict_id)
            self.dictionaries_changed.emit()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "删除失败", str(exc))

    def _import_dict(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "导入词库文件",
            "",
            "词库文件 (*.txt *.json);;所有文件 (*)",
        )
        if not file_path:
            return
        try:
            imported = self._store.import_dictionary_file(file_path)
            self.reload(select_id=imported.id)
            self.dictionaries_changed.emit()
            QMessageBox.information(
                self,
                "导入成功",
                f"已导入词库「{imported.name}」，共 {len(imported.all_words)} 个词条。",
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "导入失败", str(exc))

    def _create_dict(self) -> None:
        dlg = CreateDictionaryDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        name = dlg.name_edit.text().strip()
        raw_lines = dlg.words_edit.toPlainText().splitlines()
        words = [line.strip() for line in raw_lines if line.strip()]
        if not name or not words:
            QMessageBox.warning(self, "输入不完整", "请输入词库名称并至少填写一个词条。")
            return
        try:
            created = self._store.save_custom_dictionary(name=name, words=words)
            self.reload(select_id=created.id)
            self.dictionaries_changed.emit()
            QMessageBox.information(
                self, "创建成功", f"已创建词库「{created.name}」（{len(created.all_words)} 词）。"
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "创建失败", str(exc))

    def _delete_dict(self) -> None:
        if self._current is None:
            return
        reply = QMessageBox.question(
            self,
            "确认删除",
            f"确定删除词库「{self._current.name}」吗？",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if self._store.delete_dictionary(self._current.id):
            self._current = None
            self.reload()
            self.dictionaries_changed.emit()

"""Encrypt page for codog desktop with Single/Multi-Key segmented architecture."""

from __future__ import annotations

import re
import secrets
import string
from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ..core import (
    DictionaryData,
    EncryptOptions,
    EncryptResult,
    KeyMode,
    SecurityLevel,
    export_key_file,
    generate_dictionary_name,
    generate_random_name,
    resolve_unique_output_path,
    sanitize_filename,
    wipe_bytearray,
)
from ..core.format import MAX_KEYS
from ..storage import DictionaryStore
from .theme import apply_card_shadow, format_bytes, reveal_in_file_manager
from .widgets import (
    DropZoneWidget,
    KeyRowWidget,
    SegmentedControl,
    SmoothCheckBox,
    SmoothComboBox,
)
from .workers import EncryptWorker


class WordPickerDialog(QDialog):
    """Dialog allowing users to search and pick a specific word from a dictionary."""

    def __init__(self, dictionary: DictionaryData, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"从词库挑选 — {dictionary.name}")
        self.resize(390, 450)
        self._all_words = list(dictionary.all_words)
        self.selected_word: str | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        self._search = QLineEdit()
        self._search.setPlaceholderText("搜索词条...")
        self._search.textChanged.connect(self._filter)
        layout.addWidget(self._search)

        self._list = QListWidget()
        self._list.addItems(self._all_words)
        self._list.itemDoubleClicked.connect(self._on_accept)
        layout.addWidget(self._list, 1)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _filter(self, keyword: str) -> None:
        kw = keyword.strip().lower()
        self._list.clear()
        for w in self._all_words:
            if not kw or kw in w.lower():
                self._list.addItem(w)

    def _on_accept(self) -> None:
        item = self._list.currentItem()
        if item is None:
            return
        self.selected_word = item.text()
        self.accept()


class ExportKeyFileDialog(QDialog):
    """Modal dialog to export a passphrase-free AEAD-encrypted CDGK v1 key file."""

    def __init__(self, default_dir: Path, default_stem: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("导出加密密钥文件")
        self.resize(480, 225)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        hint = QLabel(
            "密钥文件采用独立加密并绑定当前密文（不含原密码与文件名），导出与解密均无需额外口令；建议与密文分开渠道发送。"
        )
        hint.setObjectName("mutedText")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        name_row = QHBoxLayout()
        name_row.setSpacing(8)
        name_lbl = QLabel("文件名：")
        name_lbl.setObjectName("mutedText")
        name_row.addWidget(name_lbl)
        self.name_edit = QLineEdit(default_stem)
        self.name_edit.setPlaceholderText("密钥文件名（不含后缀）")
        name_row.addWidget(self.name_edit, 1)
        self.ext_badge = QLabel(".codogkey")
        self.ext_badge.setStyleSheet(
            "background-color: #EAF4FF; color: #2672D9; border-radius: 10px; "
            "padding: 5px 10px; font-size: 11.5px; font-weight: 700;"
        )
        name_row.addWidget(self.ext_badge)
        layout.addLayout(name_row)

        self.hide_ext_cb = SmoothCheckBox("隐藏密钥文件后缀（不勾选默认保存为 .codogkey）")
        self.hide_ext_cb.setChecked(False)
        self.hide_ext_cb.toggled.connect(
            lambda checked: self.ext_badge.setText("已隐藏后缀" if checked else ".codogkey")
        )
        layout.addWidget(self.hide_ext_cb)

        dir_row = QHBoxLayout()
        dir_row.setSpacing(8)
        dir_lbl = QLabel("保存目录：")
        dir_lbl.setObjectName("mutedText")
        dir_row.addWidget(dir_lbl)
        self.dir_edit = QLineEdit(str(default_dir))
        self.dir_edit.setReadOnly(True)
        dir_row.addWidget(self.dir_edit, 1)
        browse_btn = QPushButton("更改目录")
        browse_btn.clicked.connect(self._browse_dir)
        dir_row.addWidget(browse_btn)
        layout.addLayout(dir_row)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("导出密钥文件")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("取消")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _browse_dir(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "选择密钥文件保存目录", self.dir_edit.text())
        if folder:
            self.dir_edit.setText(folder)


class EncryptPage(QWidget):
    """Rounded pastel encryption workflow view."""

    def __init__(self, dict_store: DictionaryStore, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._dict_store = dict_store
        self._dictionaries: list[DictionaryData] = []
        self._multi_key_rows: list[KeyRowWidget] = []
        self._worker: EncryptWorker | None = None
        self._last_output: Path | None = None
        self._last_encrypt_result: EncryptResult | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        container = QWidget()
        scroll.setWidget(container)
        root = QVBoxLayout(container)
        root.setContentsMargins(28, 22, 28, 28)
        root.setSpacing(18)

        # Page header
        header_box = QVBoxLayout()
        header_box.setSpacing(4)
        title = QLabel("加密文件")
        title.setObjectName("pageTitle")
        header_box.addWidget(title)
        root.addLayout(header_box)

        # Card 1: Source File
        file_card = self._make_card("1. 选择待加密文件")
        self._drop_zone = DropZoneWidget("点击或拖拽要加密的文件")
        self._drop_zone.file_selected.connect(self._on_file_selected)
        file_card.layout().addWidget(self._drop_zone)
        root.addWidget(file_card)

        # Card 2: Unified Single-Key / Multi-Key Configuration
        key_card = self._make_card("2. 密钥与解密模式")
        key_layout = key_card.layout()

        self._key_scope_seg = SegmentedControl(
            [
                ("single", "单密钥模式"),
                ("multi", "多密钥模式"),
            ],
            initial_value="single",
        )
        self._key_scope_seg.current_changed.connect(self._on_key_scope_changed)
        key_layout.addWidget(self._key_scope_seg)

        # Single-key section
        self._single_panel = QWidget()
        self._single_panel.setStyleSheet("background: transparent;")
        single_lay = QVBoxLayout(self._single_panel)
        single_lay.setContentsMargins(0, 4, 0, 0)
        single_lay.setSpacing(8)

        single_hint = QLabel("使用 1 个主密钥加密，解密时输入同一密钥即可还原。")
        single_hint.setObjectName("mutedText")
        single_lay.addWidget(single_hint)

        self._single_key_row = KeyRowWidget(
            1,
            label_text="主密钥",
            show_strength=True,
            show_generator=True,
            removable=False,
        )
        single_lay.addWidget(self._single_key_row)
        key_layout.addWidget(self._single_panel)

        # Multi-key inset sub-card (OR / AND)
        self._multi_panel = QFrame()
        self._multi_panel.setObjectName("subCard")
        multi_lay = QVBoxLayout(self._multi_panel)
        multi_lay.setContentsMargins(14, 14, 14, 14)
        multi_lay.setSpacing(10)

        rule_row = QHBoxLayout()
        rule_row.setSpacing(10)
        rule_lbl = QLabel("解密规则：")
        rule_lbl.setObjectName("mutedText")
        rule_row.addWidget(rule_lbl)

        self._multi_rule_seg = SegmentedControl(
            [
                ("or", "任一密钥可解 (OR)"),
                ("and", "全部密钥必填 (AND)"),
            ],
            initial_value="or",
        )
        self._multi_rule_seg.current_changed.connect(self._on_multi_rule_changed)
        rule_row.addWidget(self._multi_rule_seg, 1)
        multi_lay.addLayout(rule_row)

        self._multi_rule_hint = QLabel(
            "拿到其中任意 1 把密钥即可独立解密，适合多收件人分发或设置备用密码。"
        )
        self._multi_rule_hint.setObjectName("mutedText")
        self._multi_rule_hint.setWordWrap(True)
        multi_lay.addWidget(self._multi_rule_hint)

        self._multi_keys_container = QVBoxLayout()
        self._multi_keys_container.setSpacing(8)
        multi_lay.addLayout(self._multi_keys_container)

        add_key_row = QHBoxLayout()
        self._add_key_btn = QPushButton("+ 添加一把密钥")
        self._add_key_btn.setObjectName("softAccentBtn")
        self._add_key_btn.clicked.connect(self._add_multi_key_row)
        add_key_row.addWidget(self._add_key_btn)
        add_key_row.addStretch()
        multi_lay.addLayout(add_key_row)

        self._multi_panel.setVisible(False)
        key_layout.addWidget(self._multi_panel)
        root.addWidget(key_card)

        # Card 3: Output Naming, Hidden Extension & Security Options
        out_card = self._make_card("3. 输出命名、隐藏后缀与安全选项")
        out_layout = out_card.layout()

        flags_row = QHBoxLayout()
        flags_row.setSpacing(20)
        self._hide_ext_cb = SmoothCheckBox("隐藏后缀（默认推荐，输出无后缀文件）")
        self._hide_ext_cb.setChecked(True)
        self._hide_ext_cb.toggled.connect(self._update_output_preview)
        flags_row.addWidget(self._hide_ext_cb)

        self._padding_cb = SmoothCheckBox("随机体积填充（掩盖真实文件大小）")
        self._padding_cb.setChecked(False)
        flags_row.addWidget(self._padding_cb)
        flags_row.addStretch()
        out_layout.addLayout(flags_row)

        sec_row = QHBoxLayout()
        sec_row.setSpacing(10)
        sec_lbl = QLabel("Argon2id 安全等级：")
        sec_lbl.setObjectName("mutedText")
        self._sec_combo = SmoothComboBox()
        self._sec_combo.addItem("标准 (32 MiB · 手机与电脑均流畅)", SecurityLevel.STANDARD)
        self._sec_combo.addItem("高强 (64 MiB · 推荐重要文件)", SecurityLevel.HIGH)
        self._sec_combo.addItem("极致 (128 MiB · 极高抗爆破)", SecurityLevel.EXTREME)
        sec_row.addWidget(sec_lbl)
        sec_row.addWidget(self._sec_combo)
        sec_row.addStretch()
        out_layout.addLayout(sec_row)

        # Naming strategy segmented control
        self._naming_seg = SegmentedControl(
            [
                ("dictionary", "字典命名"),
                ("random", "随机字符串"),
                ("manual", "手动输入"),
            ],
            initial_value="dictionary",
        )
        self._naming_seg.current_changed.connect(self._on_strategy_changed)
        out_layout.addWidget(self._naming_seg)

        # Random controls
        self._random_box = QFrame()
        self._random_box.setObjectName("subCard")
        rand_l = QHBoxLayout(self._random_box)
        rand_l.setContentsMargins(12, 10, 12, 10)
        rand_l.setSpacing(10)
        rand_lbl = QLabel("随机长度：")
        rand_lbl.setObjectName("mutedText")
        rand_l.addWidget(rand_lbl)
        self._rand_len_spin = QSpinBox()
        self._rand_len_spin.setRange(6, 32)
        self._rand_len_spin.setValue(12)
        rand_l.addWidget(self._rand_len_spin)
        self._rand_regen_btn = QPushButton("换一个随机名")
        self._rand_regen_btn.setObjectName("softAccentBtn")
        self._rand_regen_btn.clicked.connect(self._regenerate_name)
        rand_l.addWidget(self._rand_regen_btn)
        rand_l.addStretch()
        out_layout.addWidget(self._random_box)

        # Dictionary controls
        self._dict_box = QFrame()
        self._dict_box.setObjectName("subCard")
        dict_l = QHBoxLayout(self._dict_box)
        dict_l.setContentsMargins(12, 10, 12, 10)
        dict_l.setSpacing(10)
        dict_lbl = QLabel("词库：")
        dict_lbl.setObjectName("mutedText")
        dict_l.addWidget(dict_lbl)
        self._dict_combo = SmoothComboBox()
        self._dict_combo.setMinimumWidth(180)
        self._dict_combo.currentIndexChanged.connect(lambda _: self._regenerate_name())
        dict_l.addWidget(self._dict_combo)

        self._dict_digits_cb = SmoothCheckBox("附加数字")
        self._dict_digits_cb.setChecked(True)
        self._dict_digits_cb.toggled.connect(self._on_dict_digits_toggled)
        dict_l.addWidget(self._dict_digits_cb)

        self._dict_regen_btn = QPushButton("随机组合")
        self._dict_regen_btn.setObjectName("softAccentBtn")
        self._dict_regen_btn.clicked.connect(self._regenerate_name)
        dict_l.addWidget(self._dict_regen_btn)

        self._dict_pick_btn = QPushButton("从词库点选...")
        self._dict_pick_btn.clicked.connect(self._pick_dictionary_word)
        dict_l.addWidget(self._dict_pick_btn)
        dict_l.addStretch()
        out_layout.addWidget(self._dict_box)

        # Output filename input + preview
        name_row = QHBoxLayout()
        name_row.setSpacing(8)
        name_lbl = QLabel("输出文件名：")
        name_lbl.setObjectName("mutedText")
        name_row.addWidget(name_lbl)
        self._name_edit = QLineEdit()
        self._name_edit.setPlaceholderText("加密后的文件名（不含后缀）")
        self._name_edit.textChanged.connect(self._update_output_preview)
        name_row.addWidget(self._name_edit, 1)
        self._ext_preview_lbl = QLabel("已隐藏后缀")
        self._ext_preview_lbl.setStyleSheet(
            "background-color: #EAF4FF; color: #2672D9; border-radius: 10px; "
            "padding: 5px 10px; font-size: 11.5px; font-weight: 700;"
        )
        name_row.addWidget(self._ext_preview_lbl)
        out_layout.addLayout(name_row)

        # Output directory selector
        dir_row = QHBoxLayout()
        dir_row.setSpacing(8)
        dir_lbl = QLabel("保存目录：")
        dir_lbl.setObjectName("mutedText")
        dir_row.addWidget(dir_lbl)
        self._dir_edit = QLineEdit()
        self._dir_edit.setPlaceholderText("默认与源文件同目录")
        self._dir_edit.setReadOnly(True)
        dir_row.addWidget(self._dir_edit, 1)
        self._browse_dir_btn = QPushButton("更改目录")
        self._browse_dir_btn.clicked.connect(self._choose_output_dir)
        dir_row.addWidget(self._browse_dir_btn)
        out_layout.addLayout(dir_row)

        root.addWidget(out_card)

        # Action bar & progress
        action_row = QHBoxLayout()
        action_row.setSpacing(10)
        self._encrypt_btn = QPushButton("开始加密")
        self._encrypt_btn.setObjectName("primaryBtn")
        self._encrypt_btn.clicked.connect(self._start_encrypt)
        action_row.addWidget(self._encrypt_btn)

        self._cancel_btn = QPushButton("取消")
        self._cancel_btn.setObjectName("dangerBtn")
        self._cancel_btn.setVisible(False)
        self._cancel_btn.clicked.connect(self._cancel_encrypt)
        action_row.addWidget(self._cancel_btn)

        self._export_key_btn = QPushButton("导出密钥文件")
        self._export_key_btn.setObjectName("softAccentBtn")
        self._export_key_btn.setVisible(False)
        self._export_key_btn.clicked.connect(self._export_key_file)
        action_row.addWidget(self._export_key_btn)

        self._reveal_btn = QPushButton("在文件管理器中显示")
        self._reveal_btn.setObjectName("softAccentBtn")
        self._reveal_btn.setVisible(False)
        self._reveal_btn.clicked.connect(
            lambda: reveal_in_file_manager(self._last_output) if self._last_output else None
        )
        action_row.addWidget(self._reveal_btn)
        action_row.addStretch()
        root.addLayout(action_row)

        self._progress = QProgressBar()
        self._progress.setVisible(False)
        root.addWidget(self._progress)

        self._status_lbl = QLabel("")
        self._status_lbl.setVisible(False)
        self._status_lbl.setWordWrap(True)
        root.addWidget(self._status_lbl)

        root.addStretch()

        # Pre-seed 2 rows inside multi-key panel
        self._add_multi_key_row()
        self._add_multi_key_row()
        self.refresh_dictionaries()
        self._on_strategy_changed(self._naming_seg.value)

    def _make_card(self, title: str) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        apply_card_shadow(card)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)
        lbl = QLabel(title)
        lbl.setObjectName("cardTitle")
        lay.addWidget(lbl)
        return card

    def refresh_dictionaries(self) -> None:
        prev_id = self._dict_combo.currentData()
        self._dictionaries = self._dict_store.list_dictionaries()
        self._dict_combo.blockSignals(True)
        self._dict_combo.clear()
        restore_idx = 0
        for idx, d in enumerate(self._dictionaries):
            tag = "内置" if d.is_builtin else "自定义"
            self._dict_combo.addItem(f"{d.name} [{tag}]", d.id)
            if d.id == prev_id:
                restore_idx = idx
        self._dict_combo.setCurrentIndex(restore_idx)
        self._dict_combo.blockSignals(False)
        if not self._name_edit.text().strip():
            self._regenerate_name()

    def _current_dictionary(self) -> DictionaryData | None:
        idx = self._dict_combo.currentIndex()
        if 0 <= idx < len(self._dictionaries):
            return self._dictionaries[idx]
        return None

    def _on_file_selected(self, file_path: str) -> None:
        p = Path(file_path)
        if not self._dir_edit.text().strip():
            self._dir_edit.setText(str(p.parent))
        if not self._name_edit.text().strip():
            self._regenerate_name()
        self._clear_retained_fek()
        self._reveal_btn.setVisible(False)
        self._export_key_btn.setVisible(False)
        self._status_lbl.setVisible(False)

    def _on_key_scope_changed(self, scope: str) -> None:
        is_multi = scope == "multi"
        # Carry over key #1 smoothly between single and multi modes
        if is_multi:
            first_text = self._single_key_row.key_text()
            if first_text and self._multi_key_rows and not self._multi_key_rows[0].key_text():
                self._multi_key_rows[0].set_key_text(first_text)
        else:
            if self._multi_key_rows and self._multi_key_rows[0].key_text() and not self._single_key_row.key_text():
                self._single_key_row.set_key_text(self._multi_key_rows[0].key_text())

        self._single_panel.setVisible(not is_multi)
        self._multi_panel.setVisible(is_multi)

    def _on_multi_rule_changed(self, rule: str) -> None:
        if rule == "and":
            self._multi_rule_hint.setText(
                "必须输入全部密钥（顺序无关）才可解密，单把密钥无法单独验证，适合高安全多人托管。"
            )
        else:
            self._multi_rule_hint.setText(
                "拿到其中任意 1 把密钥即可独立解密，适合多收件人分发或设置备用密码。"
            )

    def _add_multi_key_row(self) -> None:
        if len(self._multi_key_rows) >= MAX_KEYS:
            QMessageBox.information(self, "提示", f"多密钥模式最多支持 {MAX_KEYS} 把密钥。")
            return
        row = KeyRowWidget(len(self._multi_key_rows) + 1)
        row.removed.connect(self._remove_multi_key_row)
        self._multi_key_rows.append(row)
        self._multi_keys_container.addWidget(row)
        self._sync_multi_key_rows()

    def _remove_multi_key_row(self, row: KeyRowWidget) -> None:
        if len(self._multi_key_rows) <= 2:
            return
        self._multi_key_rows.remove(row)
        self._multi_keys_container.removeWidget(row)
        row.deleteLater()
        self._sync_multi_key_rows()

    def _sync_multi_key_rows(self) -> None:
        can_remove = len(self._multi_key_rows) > 2
        for i, row in enumerate(self._multi_key_rows, start=1):
            row.set_index(i)
            row.set_removable(can_remove)

    def _on_strategy_changed(self, strategy: str) -> None:
        self._random_box.setVisible(strategy == "random")
        self._dict_box.setVisible(strategy == "dictionary")
        if strategy in ("random", "dictionary"):
            self._regenerate_name()

    def _regenerate_name(self) -> None:
        strategy = self._naming_seg.value
        if strategy == "random":
            self._name_edit.setText(generate_random_name(self._rand_len_spin.value()))
        elif strategy == "dictionary":
            d = self._current_dictionary()
            if d is not None:
                self._name_edit.setText(
                    generate_dictionary_name(
                        d, with_digits=self._dict_digits_cb.isChecked(), digit_count=4
                    )
                )
            else:
                self._name_edit.setText(generate_random_name(12))

    def _dict_separator(self) -> str:
        d = self._current_dictionary()
        return (d.separator or "_") if d is not None else "_"

    def _extract_trailing_digits(self, text: str, sep: str) -> str | None:
        match = re.search(rf"{re.escape(sep)}(\d{{2,8}})$", text.strip())
        return match.group(1) if match else None

    def _on_dict_digits_toggled(self, checked: bool) -> None:
        if self._naming_seg.value != "dictionary":
            return
        current = self._name_edit.text().strip()
        if not current:
            self._regenerate_name()
            return
        sep = self._dict_separator()
        existing_digits = self._extract_trailing_digits(current, sep)
        if checked:
            if existing_digits is None:
                digits = "".join(secrets.choice(string.digits) for _ in range(4))
                self._name_edit.setText(sanitize_filename(f"{current}{sep}{digits}"))
        else:
            if existing_digits is not None:
                base = current[: -(len(sep) + len(existing_digits))]
                self._name_edit.setText(sanitize_filename(base))

    def _apply_dict_word(self, word: str) -> None:
        sep = self._dict_separator()
        if self._dict_digits_cb.isChecked():
            existing_digits = self._extract_trailing_digits(self._name_edit.text(), sep)
            digits = existing_digits or "".join(secrets.choice(string.digits) for _ in range(4))
            self._name_edit.setText(sanitize_filename(f"{word}{sep}{digits}"))
        else:
            self._name_edit.setText(sanitize_filename(word))

    def _pick_dictionary_word(self) -> None:
        d = self._current_dictionary()
        if d is None:
            return
        dlg = WordPickerDialog(d, self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.selected_word:
            self._apply_dict_word(dlg.selected_word)

    def _update_output_preview(self) -> None:
        if self._hide_ext_cb.isChecked():
            self._ext_preview_lbl.setText("已隐藏后缀")
        else:
            self._ext_preview_lbl.setText(".codog")

    def _choose_output_dir(self) -> None:
        start = self._dir_edit.text().strip() or (
            str(self._drop_zone.current_path.parent) if self._drop_zone.current_path else ""
        )
        folder = QFileDialog.getExistingDirectory(self, "选择输出保存目录", start)
        if folder:
            self._dir_edit.setText(folder)

    def _collect_keys_and_mode(self) -> tuple[list[str], KeyMode] | None:
        if self._key_scope_seg.value == "single":
            key = self._single_key_row.key_text()
            if not key:
                QMessageBox.warning(self, "密钥为空", "请输入加密主密钥。")
                return None
            return ([key], KeyMode.OR)

        keys = [row.key_text() for row in self._multi_key_rows]
        if any(not k for k in keys):
            QMessageBox.warning(self, "密钥为空", "请填写所有密钥输入框，或移除多余的空密钥行。")
            return None
        if len(set(keys)) != len(keys):
            QMessageBox.warning(self, "重复密钥", "多密钥模式下不允许输入完全相同的重复密钥。")
            return None
        if len(keys) < 2:
            QMessageBox.warning(self, "密钥不足", "多密钥模式至少需要 2 把不同的密钥。")
            return None
        mode = KeyMode.AND if self._multi_rule_seg.value == "and" else KeyMode.OR
        return (keys, mode)

    def _start_encrypt(self) -> None:
        src = self._drop_zone.current_path
        if src is None or not src.is_file():
            QMessageBox.warning(self, "缺少文件", "请先选择或拖入要加密的文件。")
            return

        collected = self._collect_keys_and_mode()
        if collected is None:
            return
        keys, key_mode = collected

        out_dir_text = self._dir_edit.text().strip()
        out_dir = Path(out_dir_text) if out_dir_text else src.parent
        stem = self._name_edit.text().strip() or generate_random_name(12)
        ext = "" if self._hide_ext_cb.isChecked() else "codog"
        output_path = resolve_unique_output_path(out_dir, stem, extension=ext)

        sec_level: SecurityLevel = self._sec_combo.currentData()
        m_kib, t_cost, p_cost = sec_level.argon2_params()
        options = EncryptOptions(
            keys=keys,
            key_mode=key_mode,
            enable_padding=self._padding_cb.isChecked(),
            argon2_m_kib=m_kib,
            argon2_t_cost=t_cost,
            argon2_p_cost=p_cost,
            retain_fek=True,
            store_extension=True,
        )

        self._clear_retained_fek()
        self._set_busy(True)
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._set_status("正在派生密钥并流式加密...", "badgeInfo")
        self._reveal_btn.setVisible(False)
        self._export_key_btn.setVisible(False)

        self._worker = EncryptWorker(src, output_path, options)
        self._worker.progress.connect(self._on_progress)
        self._worker.succeeded.connect(self._on_succeeded)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _cancel_encrypt(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self._set_status("正在取消并清理临时文件...", "badgeInfo")

    def _on_progress(self, done: int, total: int) -> None:
        if total <= 0:
            self._progress.setValue(100)
        else:
            self._progress.setValue(int(done * 100 / total))

    def _on_succeeded(self, result: EncryptResult) -> None:
        self._set_busy(False)
        self._progress.setValue(100)
        self._last_output = result.output_path
        self._last_encrypt_result = result
        self._reveal_btn.setVisible(True)
        self._export_key_btn.setVisible(result.retained_fek is not None)
        if result.key_count == 1:
            mode_text = "单密钥模式"
        elif result.key_mode == KeyMode.AND:
            mode_text = f"多密钥 · 全部必填 (AND · {result.key_count}把)"
        else:
            mode_text = f"多密钥 · 任一可解 (OR · {result.key_count}把)"
        pad_text = " · 已随机填充体积" if result.is_padded else ""
        self._set_status(
            f"加密成功！输出文件：{result.output_path.name}（{format_bytes(result.output_bytes)}）\n"
            f"模式：{mode_text}{pad_text} · 原后缀已加密保留，解密后自动还原",
            "badgeSuccess",
        )
        if self._naming_seg.value != "manual":
            self._regenerate_name()

    def _on_failed(self, error_msg: str) -> None:
        self._set_busy(False)
        self._set_status(f"加密未完成：{error_msg}", "badgeError")

    def _set_status(self, text: str, object_name: str) -> None:
        self._status_lbl.setObjectName(object_name)
        self._status_lbl.setText(text)
        self._status_lbl.setVisible(True)
        self._status_lbl.style().unpolish(self._status_lbl)
        self._status_lbl.style().polish(self._status_lbl)

    def _clear_retained_fek(self) -> None:
        if self._last_encrypt_result is not None:
            wipe_bytearray(self._last_encrypt_result.retained_fek)
            self._last_encrypt_result = None

    def _export_key_file(self) -> None:
        res = self._last_encrypt_result
        if res is None or res.retained_fek is None:
            QMessageBox.warning(self, "无法导出", "请先完成文件加密后再导出密钥文件。")
            return

        default_stem = f"{res.output_path.stem if res.output_path.suffix else res.output_path.name}_key"
        dlg = ExportKeyFileDialog(res.output_path.parent, default_stem, self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        out_dir = Path(dlg.dir_edit.text().strip() or str(res.output_path.parent))
        stem = dlg.name_edit.text().strip() or default_stem
        ext = "" if dlg.hide_ext_cb.isChecked() else "codogkey"
        key_path = resolve_unique_output_path(out_dir, stem, extension=ext)

        try:
            saved = export_key_file(
                output_path=key_path,
                fek=res.retained_fek,
                target_header_mac=res.header_mac,
                target_file_salt=res.file_salt,
            )
            reply = QMessageBox.information(
                self,
                "导出成功",
                f"加密密钥文件已导出：\n{saved.name}\n\n解密方导入该密钥文件即可直接解密对应密文，建议与密文分渠道传输。",
                QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Open,
            )
            if reply == QMessageBox.StandardButton.Open:
                reveal_in_file_manager(saved)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "导出失败", str(exc))

    def closeEvent(self, event) -> None:  # noqa: ANN001
        self._clear_retained_fek()
        super().closeEvent(event)

    def _set_busy(self, busy: bool) -> None:
        self._encrypt_btn.setEnabled(not busy)
        self._cancel_btn.setVisible(busy)
        self._progress.setVisible(busy or self._progress.value() == 100)

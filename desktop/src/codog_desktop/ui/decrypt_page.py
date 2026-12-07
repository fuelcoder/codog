"""Decrypt page for codog desktop with rounded pastel UI."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ..core import (
    CodogError,
    DecryptOptions,
    DecryptResult,
    FileInspectInfo,
    KeyFileInspectInfo,
    KeyMode,
    inspect_file,
    inspect_key_file,
    normalize_extension,
    resolve_unique_output_path,
)
from .theme import apply_card_shadow, format_bytes, reveal_in_file_manager
from .widgets import DropZoneWidget, KeyRowWidget, SegmentedControl
from .workers import DecryptWorker

COMMON_EXTENSIONS = [
    ("无后缀", ""),
    (".png", "png"),
    (".jpg", "jpg"),
    (".pdf", "pdf"),
    (".mp4", "mp4"),
    (".zip", "zip"),
    (".docx", "docx"),
    (".txt", "txt"),
]


class DecryptPage(QWidget):
    """Full decryption workflow view with header inspection and extension assignment."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._inspect_info: FileInspectInfo | None = None
        self._key_file_path: Path | None = None
        self._key_file_info: KeyFileInspectInfo | None = None
        self._key_rows: list[KeyRowWidget] = []
        self._worker: DecryptWorker | None = None
        self._last_output: Path | None = None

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

        header_box = QVBoxLayout()
        header_box.setSpacing(4)
        title = QLabel("解密文件")
        title.setObjectName("pageTitle")
        subtitle = QLabel("支持任意无后缀密文 · 自动识别单/多密钥模式并自动还原原后缀")
        subtitle.setObjectName("mutedText")
        header_box.addWidget(title)
        header_box.addWidget(subtitle)
        root.addLayout(header_box)

        # Card 1: Encrypted file
        file_card = self._make_card("1. 选择待解密文件")
        self._drop_zone = DropZoneWidget("点击或拖拽密文文件（有无后缀均可）")
        self._drop_zone.file_selected.connect(self._on_file_selected)
        file_card.layout().addWidget(self._drop_zone)

        self._inspect_lbl = QLabel("尚未选择加密文件")
        self._inspect_lbl.setObjectName("mutedText")
        self._inspect_lbl.setWordWrap(True)
        file_card.layout().addWidget(self._inspect_lbl)
        root.addWidget(file_card)

        # Card 2: Dynamic Key Inputs OR Encrypted Key File
        key_card = self._make_card("2. 解密方式与密钥")
        key_layout = key_card.layout()

        self._decrypt_method_seg = SegmentedControl(
            [
                ("passphrase", "输入密钥"),
                ("keyfile", "密钥文件"),
            ],
            initial_value="passphrase",
        )
        self._decrypt_method_seg.current_changed.connect(self._on_decrypt_method_changed)
        key_layout.addWidget(self._decrypt_method_seg)

        # Passphrase sub-panel
        self._pass_panel = QWidget()
        self._pass_panel.setStyleSheet("background: transparent;")
        pass_lay = QVBoxLayout(self._pass_panel)
        pass_lay.setContentsMargins(0, 4, 0, 0)
        pass_lay.setSpacing(8)

        self._keys_hint = QLabel("选择有效的 codog 加密文件后，将自动展示对应的密钥输入框。")
        self._keys_hint.setObjectName("mutedText")
        pass_lay.addWidget(self._keys_hint)

        self._keys_container = QVBoxLayout()
        self._keys_container.setSpacing(8)
        pass_lay.addLayout(self._keys_container)
        key_layout.addWidget(self._pass_panel)

        # Key-file sub-panel (supports both click and drag-and-drop)
        self._keyfile_panel = QFrame()
        self._keyfile_panel.setObjectName("subCard")
        kf_lay = QVBoxLayout(self._keyfile_panel)
        kf_lay.setContentsMargins(14, 14, 14, 14)
        kf_lay.setSpacing(10)

        self._kf_drop_zone = DropZoneWidget("点击或拖拽密钥文件（.codogkey 或无后缀均可）")
        self._kf_drop_zone.file_selected.connect(self._on_key_file_selected)
        kf_lay.addWidget(self._kf_drop_zone)

        self._kf_status_lbl = QLabel("请点击或拖入对应的加密密钥文件，匹配后可直接解密")
        self._kf_status_lbl.setObjectName("mutedText")
        self._kf_status_lbl.setWordWrap(True)
        kf_lay.addWidget(self._kf_status_lbl)

        self._keyfile_panel.setVisible(False)
        key_layout.addWidget(self._keyfile_panel)
        root.addWidget(key_card)

        # Card 3: Output filename (& legacy manual extension fallback)
        out_card = self._make_card("3. 解密输出设置")
        out_layout = out_card.layout()

        name_row = QHBoxLayout()
        name_row.setSpacing(8)
        name_lbl = QLabel("文件名：")
        name_lbl.setObjectName("mutedText")
        name_row.addWidget(name_lbl)
        self._name_edit = QLineEdit()
        self._name_edit.setPlaceholderText("解密后的文件名（不含后缀）")
        name_row.addWidget(self._name_edit, 1)
        out_layout.addLayout(name_row)

        self._auto_ext_lbl = QLabel("密文已加密保留原后缀，解密后将自动还原，无需手动指定。")
        self._auto_ext_lbl.setObjectName("badgeInfo")
        self._auto_ext_lbl.setWordWrap(True)
        self._auto_ext_lbl.setVisible(False)
        out_layout.addWidget(self._auto_ext_lbl)

        # Manual extension panel (shown only for legacy CDG1 files without embedded extension)
        self._manual_ext_panel = QWidget()
        self._manual_ext_panel.setStyleSheet("background: transparent;")
        manual_ext_lay = QVBoxLayout(self._manual_ext_panel)
        manual_ext_lay.setContentsMargins(0, 0, 0, 0)
        manual_ext_lay.setSpacing(8)

        ext_row = QHBoxLayout()
        ext_row.setSpacing(8)
        ext_lbl = QLabel("解密后后缀：")
        ext_lbl.setObjectName("mutedText")
        ext_row.addWidget(ext_lbl)
        self._ext_edit = QLineEdit()
        self._ext_edit.setPlaceholderText("旧版密文未内置后缀，请指定如 pdf / png（可留空）")
        ext_row.addWidget(self._ext_edit, 1)
        manual_ext_lay.addLayout(ext_row)

        chips_row = QHBoxLayout()
        chips_row.setSpacing(6)
        chips_lbl = QLabel("常用后缀：")
        chips_lbl.setObjectName("mutedText")
        chips_row.addWidget(chips_lbl)
        for label, ext_val in COMMON_EXTENSIONS:
            btn = QPushButton(label)
            btn.setObjectName("chipBtn")
            btn.clicked.connect(lambda _checked=False, v=ext_val: self._ext_edit.setText(v))
            chips_row.addWidget(btn)
        chips_row.addStretch()
        manual_ext_lay.addLayout(chips_row)

        self._manual_ext_panel.setVisible(False)
        out_layout.addWidget(self._manual_ext_panel)

        dir_row = QHBoxLayout()
        dir_row.setSpacing(8)
        dir_lbl = QLabel("保存目录：")
        dir_lbl.setObjectName("mutedText")
        dir_row.addWidget(dir_lbl)
        self._dir_edit = QLineEdit()
        self._dir_edit.setPlaceholderText("默认与密文同目录")
        self._dir_edit.setReadOnly(True)
        dir_row.addWidget(self._dir_edit, 1)
        browse_btn = QPushButton("更改目录")
        browse_btn.clicked.connect(self._choose_output_dir)
        dir_row.addWidget(browse_btn)
        out_layout.addLayout(dir_row)

        root.addWidget(out_card)

        # Action bar
        action_row = QHBoxLayout()
        action_row.setSpacing(10)
        self._decrypt_btn = QPushButton("开始解密")
        self._decrypt_btn.setObjectName("primaryBtn")
        self._decrypt_btn.setEnabled(False)
        self._decrypt_btn.clicked.connect(self._start_decrypt)
        action_row.addWidget(self._decrypt_btn)

        self._cancel_btn = QPushButton("取消")
        self._cancel_btn.setObjectName("dangerBtn")
        self._cancel_btn.setVisible(False)
        self._cancel_btn.clicked.connect(self._cancel_decrypt)
        action_row.addWidget(self._cancel_btn)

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

    def _rebuild_key_rows(self, count: int, *, single_label: bool = False) -> None:
        while self._key_rows:
            row = self._key_rows.pop()
            self._keys_container.removeWidget(row)
            row.deleteLater()

        for i in range(1, count + 1):
            row = KeyRowWidget(
                i,
                label_text="主密钥" if (single_label and count == 1) else f"密钥 {i}",
                show_strength=False,
                show_generator=False,
                removable=False,
            )
            self._key_rows.append(row)
            self._keys_container.addWidget(row)

    def _on_file_selected(self, file_path: str) -> None:
        p = Path(file_path)
        self._reveal_btn.setVisible(False)
        self._status_lbl.setVisible(False)

        try:
            info = inspect_file(p)
        except (CodogError, OSError) as exc:
            self._inspect_info = None
            self._decrypt_btn.setEnabled(False)
            self._rebuild_key_rows(0)
            self._auto_ext_lbl.setVisible(False)
            self._manual_ext_panel.setVisible(False)
            self._set_inspect_badge(f"无法识别为有效的 codog 加密文件：{exc}", "badgeError")
            self._keys_hint.setText("请先选择有效的 codog 加密文件。")
            return

        self._inspect_info = info
        self._decrypt_btn.setEnabled(True)
        self._auto_ext_lbl.setVisible(info.has_ext)
        self._manual_ext_panel.setVisible(not info.has_ext)
        if info.key_mode == KeyMode.OR and info.key_count == 1:
            mode_desc = "单密钥模式"
            hint = "请输入加密时设置的主密钥："
            is_single = True
        elif info.key_mode == KeyMode.OR:
            mode_desc = f"多密钥模式 · 任一密钥可解 (OR · 共 {info.key_count} 把密钥)"
            hint = "只需输入其中任意 1 把有效密钥即可解密："
            is_single = False
        else:
            mode_desc = f"多密钥模式 · 全部密钥必填 (AND · 需集齐全部 {info.key_count} 把密钥)"
            hint = f"请输入全部 {info.required_input_keys} 把密钥（顺序不限）："
            is_single = False

        m_mib = info.argon2_m_kib // 1024
        pad_tag = " · 已开启随机体积填充" if info.is_padded else ""
        ext_tag = " · 已内置加密后缀" if info.has_ext else ""
        self._set_inspect_badge(
            f"已识别 codog v{info.version} 文件 · {mode_desc} · Argon2id {m_mib} MiB{pad_tag}{ext_tag}",
            "badgeInfo",
        )
        self._keys_hint.setText(hint)
        self._rebuild_key_rows(info.required_input_keys, single_label=is_single)

        stem = p.stem if p.suffix.lower() == ".codog" else p.name
        self._name_edit.setText(f"{stem}_decrypted")
        if not self._dir_edit.text().strip():
            self._dir_edit.setText(str(p.parent))
        self._refresh_key_file_match()

    def _on_decrypt_method_changed(self, method: str) -> None:
        use_kf = method == "keyfile"
        self._pass_panel.setVisible(not use_kf)
        self._keyfile_panel.setVisible(use_kf)
        self._refresh_key_file_match()

    def _on_key_file_selected(self, file_path: str) -> None:
        p = Path(file_path)
        try:
            self._key_file_info = inspect_key_file(p)
            self._key_file_path = p
        except (CodogError, OSError) as exc:
            self._key_file_info = None
            self._key_file_path = None
            self._set_kf_badge(f"无效的密钥文件：{exc}", "badgeError")
            return
        self._refresh_key_file_match()

    def _refresh_key_file_match(self) -> None:
        if self._key_file_info is None:
            return
        if self._inspect_info is None:
            self._set_kf_badge("已读取有效密钥文件，请先选择密文文件", "badgeInfo")
        elif self._key_file_info.target_mac == self._inspect_info.header_mac:
            self._set_kf_badge("密钥文件与当前密文完全匹配，可直接点击「开始解密」", "badgeSuccess")
        else:
            self._set_kf_badge("该密钥文件与当前选中的密文文件不匹配！", "badgeError")

    def _set_kf_badge(self, text: str, object_name: str) -> None:
        self._kf_status_lbl.setObjectName(object_name)
        self._kf_status_lbl.setText(text)
        self._kf_status_lbl.style().unpolish(self._kf_status_lbl)
        self._kf_status_lbl.style().polish(self._kf_status_lbl)

    def _set_inspect_badge(self, text: str, object_name: str) -> None:
        self._inspect_lbl.setObjectName(object_name)
        self._inspect_lbl.setText(text)
        self._inspect_lbl.style().unpolish(self._inspect_lbl)
        self._inspect_lbl.style().polish(self._inspect_lbl)

    def _choose_output_dir(self) -> None:
        start = self._dir_edit.text().strip() or (
            str(self._drop_zone.current_path.parent) if self._drop_zone.current_path else ""
        )
        folder = QFileDialog.getExistingDirectory(self, "选择解密保存目录", start)
        if folder:
            self._dir_edit.setText(folder)

    def _start_decrypt(self) -> None:
        src = self._drop_zone.current_path
        if src is None or self._inspect_info is None:
            QMessageBox.warning(self, "提示", "请先选择有效的 codog 加密文件。")
            return

        out_dir_text = self._dir_edit.text().strip()
        out_dir = Path(out_dir_text) if out_dir_text else src.parent
        stem = self._name_edit.text().strip() or f"{src.name}_decrypted"
        auto_ext = self._inspect_info.has_ext
        ext = "" if auto_ext else normalize_extension(self._ext_edit.text())
        output_path = resolve_unique_output_path(out_dir, stem, extension=ext)

        if self._decrypt_method_seg.value == "keyfile":
            if self._key_file_path is None or self._key_file_info is None:
                QMessageBox.warning(self, "缺少密钥文件", "请先选择一个有效的 codog 密钥文件。")
                return
            if self._key_file_info.target_mac != self._inspect_info.header_mac:
                QMessageBox.warning(self, "文件不匹配", "所选密钥文件与当前密文文件不匹配，无法解密。")
                return
            options = DecryptOptions(
                key_file_path=self._key_file_path,
                auto_restore_extension=auto_ext,
            )
        else:
            keys = [row.key_text() for row in self._key_rows]
            if any(not k for k in keys):
                QMessageBox.warning(self, "密钥缺失", "请完整填写所有密钥输入框。")
                return
            if self._inspect_info.key_mode == KeyMode.AND and len(set(keys)) != len(keys):
                QMessageBox.warning(self, "重复密钥", "AND 模式需要输入彼此不同的全部密钥。")
                return
            options = DecryptOptions(keys=keys, auto_restore_extension=auto_ext)

        self._set_busy(True)
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._set_status("正在验证密钥并流式解密...", "badgeInfo")
        self._reveal_btn.setVisible(False)

        self._worker = DecryptWorker(src, output_path, options)
        self._worker.progress.connect(self._on_progress)
        self._worker.succeeded.connect(self._on_succeeded)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _cancel_decrypt(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self._set_status("正在取消并清理临时文件...", "badgeInfo")

    def _on_progress(self, done: int, total: int) -> None:
        if total <= 0:
            self._progress.setValue(100)
        else:
            self._progress.setValue(int(done * 100 / total))

    def _on_succeeded(self, result: DecryptResult) -> None:
        self._set_busy(False)
        self._progress.setValue(100)
        self._last_output = result.output_path
        self._reveal_btn.setVisible(True)

        msg = (
            f"解密成功！已输出：{result.output_path.name}（{format_bytes(result.output_bytes)}）"
        )
        self._set_status(msg, "badgeSuccess")

    def _on_failed(self, error_msg: str) -> None:
        self._set_busy(False)
        self._set_status(f"解密失败：{error_msg}", "badgeError")

    def _set_status(self, text: str, object_name: str) -> None:
        self._status_lbl.setObjectName(object_name)
        self._status_lbl.setText(text)
        self._status_lbl.setVisible(True)
        self._status_lbl.style().unpolish(self._status_lbl)
        self._status_lbl.style().polish(self._status_lbl)

    def _set_busy(self, busy: bool) -> None:
        self._decrypt_btn.setEnabled((not busy) and self._inspect_info is not None)
        self._cancel_btn.setVisible(busy)
        self._progress.setVisible(busy or self._progress.value() == 100)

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
    KeyMode,
    inspect_file,
    normalize_extension,
    resolve_unique_output_path,
)
from .theme import apply_card_shadow, format_bytes, reveal_in_file_manager
from .widgets import DropZoneWidget, KeyRowWidget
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
        subtitle = QLabel("支持任意无后缀密文 · 自动识别单/多密钥模式并由你指定还原后缀")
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

        # Card 2: Dynamic Key Inputs
        key_card = self._make_card("2. 输入解密密钥")
        self._keys_hint = QLabel("选择有效的 codog 加密文件后，将自动展示对应的密钥输入框。")
        self._keys_hint.setObjectName("mutedText")
        key_card.layout().addWidget(self._keys_hint)

        self._keys_container = QVBoxLayout()
        self._keys_container.setSpacing(8)
        key_card.layout().addLayout(self._keys_container)
        root.addWidget(key_card)

        # Card 3: Output filename & extension
        out_card = self._make_card("3. 解密输出文件名与后缀")
        out_layout = out_card.layout()

        name_ext_row = QHBoxLayout()
        name_ext_row.setSpacing(8)
        name_lbl = QLabel("文件名：")
        name_lbl.setObjectName("mutedText")
        name_ext_row.addWidget(name_lbl)
        self._name_edit = QLineEdit()
        self._name_edit.setPlaceholderText("解密后的文件名（不含后缀）")
        name_ext_row.addWidget(self._name_edit, 2)

        ext_lbl = QLabel("解密后后缀：")
        ext_lbl.setObjectName("mutedText")
        name_ext_row.addWidget(ext_lbl)
        self._ext_edit = QLineEdit()
        self._ext_edit.setPlaceholderText("如 pdf / png（可留空）")
        self._ext_edit.setMinimumWidth(185)
        self._ext_edit.setMaximumWidth(230)
        name_ext_row.addWidget(self._ext_edit, 1)
        out_layout.addLayout(name_ext_row)

        # Quick extension chips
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
        out_layout.addLayout(chips_row)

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
            self._set_inspect_badge(f"无法识别为有效的 codog 加密文件：{exc}", "badgeError")
            self._keys_hint.setText("请先选择有效的 codog 加密文件。")
            return

        self._inspect_info = info
        self._decrypt_btn.setEnabled(True)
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
        self._set_inspect_badge(
            f"已识别 codog v{info.version} 文件 · {mode_desc} · Argon2id {m_mib} MiB{pad_tag}",
            "badgeInfo",
        )
        self._keys_hint.setText(hint)
        self._rebuild_key_rows(info.required_input_keys, single_label=is_single)

        stem = p.stem if p.suffix.lower() == ".codog" else p.name
        self._name_edit.setText(f"{stem}_decrypted")
        if not self._dir_edit.text().strip():
            self._dir_edit.setText(str(p.parent))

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

        keys = [row.key_text() for row in self._key_rows]
        if any(not k for k in keys):
            QMessageBox.warning(self, "密钥缺失", "请完整填写所有密钥输入框。")
            return
        if self._inspect_info.key_mode == KeyMode.AND and len(set(keys)) != len(keys):
            QMessageBox.warning(self, "重复密钥", "AND 模式需要输入彼此不同的全部密钥。")
            return

        out_dir_text = self._dir_edit.text().strip()
        out_dir = Path(out_dir_text) if out_dir_text else src.parent
        stem = self._name_edit.text().strip() or f"{src.name}_decrypted"
        ext = normalize_extension(self._ext_edit.text())
        output_path = resolve_unique_output_path(out_dir, stem, extension=ext)

        options = DecryptOptions(keys=keys)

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

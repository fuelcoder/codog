"""Offscreen PySide6 GUI smoke tests for codog desktop."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from codog_desktop.core import EncryptOptions, KeyMode, encrypt_file
from codog_desktop.ui.main_window import MainWindow
from codog_desktop.ui.theme import APP_STYLESHEET


def _get_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
        app.setStyleSheet(APP_STYLESHEET)
    return app  # type: ignore[return-value]


def test_main_window_and_pages_smoke(tmp_path: Path) -> None:
    _get_app()
    win = MainWindow()

    # Default encrypt page settings: single-key mode, hide extension ON, dictionaries loaded
    enc_page = win._encrypt_page
    assert enc_page._hide_ext_cb.isChecked() is True
    assert enc_page._key_scope_seg.value == "single"
    assert enc_page._single_panel.isHidden() is False
    assert enc_page._multi_panel.isHidden() is True
    assert len(enc_page._dictionaries) >= 1
    assert any(d.id == "disguise" for d in enc_page._dictionaries)

    # Carry over key text when switching to multi-key mode (OR / AND sub-modes)
    enc_page._single_key_row.set_key_text("my-primary-key")
    enc_page._key_scope_seg.set_value("multi")
    assert enc_page._single_panel.isHidden() is True
    assert enc_page._multi_panel.isHidden() is False
    assert len(enc_page._multi_key_rows) == 2
    assert enc_page._multi_key_rows[0].key_text() == "my-primary-key"
    assert enc_page._multi_rule_seg.value == "or"

    # Switch multi-key sub-mode to AND
    enc_page._multi_rule_seg.set_value("and")
    enc_page._multi_key_rows[1].set_key_text("my-second-key")
    collected = enc_page._collect_keys_and_mode()
    assert collected == (["my-primary-key", "my-second-key"], KeyMode.AND)

    # Decrypt page dynamically updates key rows upon selecting an AND-mode encrypted file
    src = tmp_path / "doc.txt"
    enc = tmp_path / "secret_no_ext"
    src.write_text("smoke test payload", encoding="utf-8")
    encrypt_file(
        src,
        enc,
        EncryptOptions(
            keys=["k-one", "k-two", "k-three"],
            key_mode=KeyMode.AND,
            argon2_m_kib=8 * 1024,
            argon2_t_cost=1,
            argon2_p_cost=1,
        ),
    )

    dec_page = win._decrypt_page
    dec_page._drop_zone.set_file(enc)
    assert dec_page._inspect_info is not None
    assert dec_page._inspect_info.key_mode == KeyMode.AND
    assert len(dec_page._key_rows) == 3
    assert dec_page._decrypt_btn.isEnabled() is True

    win.close()

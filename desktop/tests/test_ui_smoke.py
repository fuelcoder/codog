"""Offscreen PySide6 GUI smoke tests for codog desktop."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from codog_desktop.core import (
    EncryptOptions,
    KeyMode,
    encrypt_file,
    export_key_file,
    inspect_key_file,
    wipe_bytearray,
)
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
    enc_res = encrypt_file(
        src,
        enc,
        EncryptOptions(
            keys=["k-one", "k-two", "k-three"],
            key_mode=KeyMode.AND,
            argon2_m_kib=8 * 1024,
            argon2_t_cost=1,
            argon2_p_cost=1,
            retain_fek=True,
        ),
    )
    assert enc_res.retained_fek is not None
    kf_match = tmp_path / "secret_no_ext.codogkey"
    try:
        export_key_file(
            output_path=kf_match,
            fek=bytes(enc_res.retained_fek),
            target_header_mac=enc_res.header_mac,
            target_file_salt=enc_res.file_salt,
        )
    finally:
        wipe_bytearray(enc_res.retained_fek)

    # Another encrypted file's key file to verify mismatch detection
    enc_other = tmp_path / "other_no_ext"
    enc_other_res = encrypt_file(
        src,
        enc_other,
        EncryptOptions(
            keys=["other-key"],
            key_mode=KeyMode.OR,
            argon2_m_kib=8 * 1024,
            argon2_t_cost=1,
            argon2_p_cost=1,
            retain_fek=True,
        ),
    )
    assert enc_other_res.retained_fek is not None
    kf_other = tmp_path / "other_no_ext.codogkey"
    try:
        export_key_file(
            output_path=kf_other,
            fek=bytes(enc_other_res.retained_fek),
            target_header_mac=enc_other_res.header_mac,
            target_file_salt=enc_other_res.file_salt,
        )
    finally:
        wipe_bytearray(enc_other_res.retained_fek)

    dec_page = win._decrypt_page
    dec_page._drop_zone.set_file(enc)
    assert dec_page._inspect_info is not None
    assert dec_page._inspect_info.key_mode == KeyMode.AND
    assert dec_page._inspect_info.has_ext is True
    assert dec_page._auto_ext_lbl.isHidden() is False
    assert dec_page._manual_ext_panel.isHidden() is True
    assert len(dec_page._key_rows) == 3
    assert dec_page._decrypt_btn.isEnabled() is True

    # Legacy file (store_extension=False) shows manual extension input panel
    enc_legacy = tmp_path / "legacy_no_ext"
    encrypt_file(
        src,
        enc_legacy,
        EncryptOptions(
            keys=["legacy-key"],
            argon2_m_kib=8 * 1024,
            argon2_t_cost=1,
            argon2_p_cost=1,
            store_extension=False,
        ),
    )
    dec_page._drop_zone.set_file(enc_legacy)
    assert dec_page._inspect_info is not None
    assert dec_page._inspect_info.has_ext is False
    assert dec_page._auto_ext_lbl.isHidden() is True
    assert dec_page._manual_ext_panel.isHidden() is False

    # Restore enc for keyfile verification
    dec_page._drop_zone.set_file(enc)

    # Switch decrypt method to keyfile mode and verify match / mismatch status badges
    assert dec_page._decrypt_method_seg.value == "passphrase"
    assert dec_page._keyfile_panel.isHidden() is True
    dec_page._decrypt_method_seg.set_value("keyfile")
    assert dec_page._pass_panel.isHidden() is True
    assert dec_page._keyfile_panel.isHidden() is False

    dec_page._kf_drop_zone.set_file(kf_match)
    assert dec_page._key_file_path == kf_match
    assert dec_page._kf_status_lbl.objectName() == "badgeSuccess"

    dec_page._kf_drop_zone.set_file(kf_other)
    assert dec_page._key_file_path == kf_other
    assert dec_page._kf_status_lbl.objectName() == "badgeError"

    win.close()

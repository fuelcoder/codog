"""Tests for filename generation, dictionaries, sanitization, and key strength."""

from __future__ import annotations

from pathlib import Path

from codog_desktop.core.naming import (
    evaluate_key_strength,
    generate_dictionary_name,
    generate_random_key,
    generate_random_name,
    normalize_extension,
    resolve_unique_output_path,
    sanitize_filename,
)
from codog_desktop.storage.dict_store import DictionaryStore


def test_sanitize_filename_cross_platform() -> None:
    assert sanitize_filename('bad<>:"/\\|?*name') == "bad_name"
    assert sanitize_filename("CON") == "f_CON"
    assert sanitize_filename("nul.txt") == "f_nul.txt"
    assert sanitize_filename("   ...  ") == "codog_file"
    assert sanitize_filename("清风_手记") == "清风_手记"


def test_normalize_extension() -> None:
    assert normalize_extension(".pdf") == "pdf"
    assert normalize_extension("..PNG ") == "PNG"
    assert normalize_extension("   ") == ""
    assert normalize_extension("tar.gz") == "tar.gz"


def test_random_and_dictionary_names(tmp_path: Path) -> None:
    rand_name = generate_random_name(14)
    assert len(rand_name) == 14
    assert all(c not in "0o1li" for c in rand_name)

    store = DictionaryStore(user_dir=tmp_path / "user_data")
    dicts = store.list_dictionaries()
    assert [d.id for d in dicts] == ["disguise"]

    for d in dicts:
        generated = generate_dictionary_name(d, with_digits=True, digit_count=4)
        assert len(generated) >= 5
        assert sanitize_filename(generated) == generated

    # Import custom .txt dictionary
    txt_file = tmp_path / "my_words.txt"
    txt_file.write_text("# comment\napple\nbanana, cherry\n", encoding="utf-8")
    imported = store.import_dictionary_file(txt_file, name="水果词库")
    assert not imported.is_builtin
    assert set(imported.all_words) == {"apple", "banana", "cherry"}

    # Add & remove individual words on built-in dictionary (persisted as user override)
    updated_builtin = store.add_word("disguise", "my_custom_token")
    assert updated_builtin.is_builtin is True
    assert "my_custom_token" in updated_builtin.all_words
    reloaded_builtin = next(d for d in store.list_dictionaries() if d.id == "disguise")
    assert "my_custom_token" in reloaded_builtin.all_words

    after_remove = store.remove_word("disguise", "my_custom_token")
    assert "my_custom_token" not in after_remove.all_words

    # Reload and verify persistence + deletion (both custom and built-in)
    reloaded_ids = [d.id for d in store.list_dictionaries()]
    assert imported.id in reloaded_ids
    assert store.delete_custom_dictionary(imported.id) is True
    assert imported.id not in [d.id for d in store.list_dictionaries()]

    assert store.delete_dictionary("disguise") is True
    assert "disguise" not in [d.id for d in store.list_dictionaries()]


def test_resolve_unique_output_path(tmp_path: Path) -> None:
    p1 = resolve_unique_output_path(tmp_path, "report", extension="")
    assert p1.name == "report"
    p1.write_bytes(b"1")

    p2 = resolve_unique_output_path(tmp_path, "report", extension="")
    assert p2.name == "report_1"

    p3 = resolve_unique_output_path(tmp_path, "report", extension=".codog")
    assert p3.name == "report.codog"


def test_key_strength_and_generator() -> None:
    assert evaluate_key_strength("")[0] == 0
    assert evaluate_key_strength("12345")[0] == 1
    assert evaluate_key_strength(generate_random_key(24))[0] == 4

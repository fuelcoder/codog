"""Verify Python core decrypts all shared cross-language golden test vectors."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from codog_desktop.core import (
    DecryptOptions,
    KeyMode,
    decrypt_file,
    inspect_file,
    inspect_key_file,
)

VECTORS_PATH = Path(__file__).resolve().parents[2] / "spec" / "test_vectors" / "vectors.json"


def test_shared_golden_vectors(tmp_path: Path) -> None:
    assert VECTORS_PATH.is_file(), f"Missing golden vectors file: {VECTORS_PATH}"
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert data["protocol"] == "codog-v1"
    assert len(data["vectors"]) >= 5

    for vec in data["vectors"]:
        ct_path = tmp_path / f"{vec['name']}.cdg"
        ct_path.write_bytes(base64.b64decode(vec["ciphertext_b64"]))

        info = inspect_file(ct_path)
        expected_mode = KeyMode.OR if vec["key_mode"] == "OR" else KeyMode.AND
        assert info.key_mode == expected_mode
        assert info.key_count == len(vec["encrypt_keys"])
        assert info.is_padded is vec["enable_padding"]
        assert info.has_ext is vec.get("store_extension", False)

        expected_pt = base64.b64decode(vec["plaintext_b64"])
        expected_ext = vec.get("expected_extension")
        for idx, dkeys in enumerate(vec["decrypt_key_sets"]):
            out_path = tmp_path / f"{vec['name']}_{idx}.out"
            dec_res = decrypt_file(ct_path, out_path, DecryptOptions(keys=dkeys))
            actual_pt = out_path.read_bytes()
            assert actual_pt == expected_pt
            assert dec_res.recovered_extension == expected_ext
            assert hashlib.sha256(actual_pt).hexdigest() == vec["plaintext_sha256"]

        if "key_file_b64" in vec:
            kf_path = tmp_path / f"{vec['name']}.codogkey"
            kf_path.write_bytes(base64.b64decode(vec["key_file_b64"]))
            kf_info = inspect_key_file(kf_path)
            assert kf_info.target_mac == info.header_mac
            kf_base = tmp_path / f"{vec['name']}_kf_auto"
            kf_res = decrypt_file(
                ct_path,
                kf_base,
                DecryptOptions(key_file_path=kf_path, auto_restore_extension=True),
            )
            if expected_ext:
                assert kf_res.output_path.name == f"{vec['name']}_kf_auto.{expected_ext}"
            else:
                assert kf_res.output_path == kf_base
            actual_kf_pt = kf_res.output_path.read_bytes()
            assert actual_kf_pt == expected_pt
            assert hashlib.sha256(actual_kf_pt).hexdigest() == vec["plaintext_sha256"]

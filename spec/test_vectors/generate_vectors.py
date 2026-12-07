"""Generate cross-language golden test vectors for codog v1 (Python <-> Flutter/Dart).

Run via:
    cd desktop && uv run python ../spec/test_vectors/generate_vectors.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import tempfile
from pathlib import Path

# Allow running directly from repo root or desktop/
REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "desktop" / "src"))

from codog_desktop.core import (  # noqa: E402
    DecryptOptions,
    EncryptOptions,
    KeyMode,
    decrypt_file,
    encrypt_file,
    export_key_file,
    wipe_bytearray,
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate() -> None:
    out_path = Path(__file__).resolve().parent / "vectors.json"

    cases = [
        {
            "name": "or_single_key_small",
            "key_mode": "OR",
            "encrypt_keys": ["codog-v1-secret-passphrase"],
            "decrypt_key_sets": [["codog-v1-secret-passphrase"]],
            "enable_padding": False,
            "chunk_size": 4096,
            "plaintext": b"Hello codog v1 cross-platform interoperability!",
            "store_extension": False,
        },
        {
            "name": "or_multi_key_unicode_padded",
            "key_mode": "OR",
            "encrypt_keys": ["alpha-key", "密钥二-中文测试", "gamma#2026!"],
            "decrypt_key_sets": [["alpha-key"], ["密钥二-中文测试"], ["gamma#2026!"]],
            "enable_padding": True,
            "chunk_size": 4096,
            "plaintext": bytes(range(256)) * 20,  # 5120 bytes (> 1 chunk)
            "export_key_file": True,
            "store_extension": True,
            "original_extension": "pdf",
        },
        {
            "name": "and_three_keys_order_independent",
            "key_mode": "AND",
            "encrypt_keys": ["first-part", "second-part", "third-part"],
            "decrypt_key_sets": [
                ["first-part", "second-part", "third-part"],
                ["third-part", "first-part", "second-part"],
            ],
            "enable_padding": False,
            "chunk_size": 4096,
            "plaintext": b"Multi-custody AND mode payload across chunks. " * 250,
            "export_key_file": True,
            "store_extension": True,
            "original_extension": "png",
        },
        {
            "name": "empty_file_unpadded",
            "key_mode": "OR",
            "encrypt_keys": ["empty-key"],
            "decrypt_key_sets": [["empty-key"]],
            "enable_padding": False,
            "chunk_size": 4096,
            "plaintext": b"",
            "store_extension": True,
            "original_extension": "txt",
        },
        {
            "name": "exact_chunk_boundary_padded",
            "key_mode": "AND",
            "encrypt_keys": ["left-half", "right-half"],
            "decrypt_key_sets": [["right-half", "left-half"]],
            "enable_padding": True,
            "chunk_size": 4096,
            "plaintext": b"A" * 4096,
            "store_extension": True,
            "original_extension": "",
        },
    ]

    vectors = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for case in cases:
            src = tmp_dir / f"{case['name']}.in"
            enc = tmp_dir / f"{case['name']}.cdg"
            src.write_bytes(case["plaintext"])

            mode = KeyMode.OR if case["key_mode"] == "OR" else KeyMode.AND
            want_key_file = bool(case.get("export_key_file", False))
            store_ext = bool(case.get("store_extension", False))
            orig_ext = case.get("original_extension")
            enc_res = encrypt_file(
                src,
                enc,
                EncryptOptions(
                    keys=case["encrypt_keys"],
                    key_mode=mode,
                    enable_padding=case["enable_padding"],
                    argon2_m_kib=8 * 1024,  # 8 MiB for fast cross-language CI tests
                    argon2_t_cost=1,
                    argon2_p_cost=1,
                    chunk_size=case["chunk_size"],
                    retain_fek=want_key_file,
                    store_extension=store_ext,
                    original_extension=str(orig_ext) if orig_ext is not None else None,
                ),
            )
            ct_bytes = enc.read_bytes()

            # Self-verify all decrypt key sets
            for idx, dkeys in enumerate(case["decrypt_key_sets"]):
                dec = tmp_dir / f"{case['name']}_{idx}.out"
                dec_res = decrypt_file(enc, dec, DecryptOptions(keys=dkeys))
                assert dec.read_bytes() == case["plaintext"], f"Self-check failed for {case['name']}"
                expected_ext = str(orig_ext) if store_ext else None
                assert dec_res.recovered_extension == expected_ext

            vec_entry: dict[str, object] = {
                "name": case["name"],
                "key_mode": case["key_mode"],
                "encrypt_keys": case["encrypt_keys"],
                "decrypt_key_sets": case["decrypt_key_sets"],
                "enable_padding": case["enable_padding"],
                "chunk_size": case["chunk_size"],
                "store_extension": store_ext,
                "expected_extension": str(orig_ext) if store_ext else None,
                "plaintext_b64": _b64(case["plaintext"]),
                "plaintext_sha256": _sha256_hex(case["plaintext"]),
                "ciphertext_b64": _b64(ct_bytes),
            }

            if want_key_file:
                assert enc_res.retained_fek is not None
                kf_path = tmp_dir / f"{case['name']}.codogkey"
                try:
                    export_key_file(
                        output_path=kf_path,
                        fek=bytes(enc_res.retained_fek),
                        target_header_mac=enc_res.header_mac,
                        target_file_salt=enc_res.file_salt,
                    )
                finally:
                    wipe_bytearray(enc_res.retained_fek)
                dec_kf = tmp_dir / f"{case['name']}_kf.out"
                decrypt_file(
                    enc,
                    dec_kf,
                    DecryptOptions(key_file_path=kf_path),
                )
                assert dec_kf.read_bytes() == case["plaintext"], f"Key-file self-check failed for {case['name']}"
                vec_entry["key_file_b64"] = _b64(kf_path.read_bytes())

            vectors.append(vec_entry)

    payload = {
        "protocol": "codog-v1",
        "version": 1,
        "generated_by": "codog-desktop-python",
        "vectors": vectors,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Generated {len(vectors)} golden vectors -> {out_path}")


if __name__ == "__main__":
    generate()

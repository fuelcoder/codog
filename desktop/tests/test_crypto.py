"""Comprehensive unit & security tests for codog v1 core encryption engine."""

from __future__ import annotations

import hashlib
import os
import struct
import threading
from pathlib import Path

import pytest

from codog_desktop.core import (
    CancelledError,
    CorruptedHeaderError,
    DecryptOptions,
    EncryptOptions,
    InvalidConfigError,
    InvalidFormatError,
    KeyMode,
    TamperedHeaderError,
    TamperedPayloadError,
    TruncatedFileError,
    UnsupportedVersionError,
    WrongKeyError,
    decrypt_file,
    encrypt_file,
    inspect_file,
)
from codog_desktop.core.format import PREFIX_STRUCT

# Fast Argon2id params strictly for unit test speed (still within valid protocol bounds)
FAST_M_KIB = 8 * 1024  # 8 MiB (protocol minimum)
FAST_T_COST = 1
FAST_P_COST = 1


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


@pytest.mark.parametrize(
    "size,chunk_size,enable_padding",
    [
        (0, 4096, False),           # empty file, unpadded
        (0, 4096, True),            # empty file, padded
        (13, 4096, False),          # tiny file
        (13, 4096, True),           # tiny file, padded
        (4096, 4096, False),        # exact 1 chunk boundary
        (4096, 4096, True),         # exact 1 chunk boundary + padding (triggers extra final chunk)
        (4097, 4096, False),        # 1 chunk + 1 byte
        (4097, 4096, True),         # 1 chunk + 1 byte + padding
        (200_000, 16384, False),    # multi-chunk unpadded
        (200_000, 16384, True),     # multi-chunk padded
    ],
)
def test_roundtrip_sizes_and_padding(
    tmp_path: Path, size: int, chunk_size: int, enable_padding: bool
) -> None:
    src = tmp_path / "secret_report.pdf"
    enc = tmp_path / "hidden_name_no_ext"
    dec = tmp_path / "restored.pdf"

    payload = os.urandom(size)
    src.write_bytes(payload)

    enc_res = encrypt_file(
        src,
        enc,
        EncryptOptions(
            keys=["alpha-key-123"],
            key_mode=KeyMode.OR,
            enable_padding=enable_padding,
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
            chunk_size=chunk_size,
        ),
    )
    assert enc_res.output_path == enc
    assert enc_res.input_bytes == size
    assert enc_res.is_padded is enable_padding

    # Zero original metadata check: original filename/ext must NOT appear in ciphertext
    raw_ct = enc.read_bytes()
    assert b"secret_report" not in raw_ct
    assert b".pdf" not in raw_ct

    info = inspect_file(enc)
    assert info.key_mode == KeyMode.OR
    assert info.key_count == 1
    assert info.required_input_keys == 1
    assert info.is_padded is enable_padding

    dec_res = decrypt_file(enc, dec, DecryptOptions(keys=["alpha-key-123"]))
    assert dec_res.output_bytes == size
    assert _sha256(dec) == _sha256(src)


def test_or_mode_multi_key_any_key_decrypts(tmp_path: Path) -> None:
    src = tmp_path / "photo.png"
    enc = tmp_path / "amber_wolf_42"
    src.write_bytes(b"\x89PNG\r\n\x1a\n" + os.urandom(90_000))

    keys = ["owner-master-key", "friend-alice-key", "备份中文密码🔑"]
    encrypt_file(
        src,
        enc,
        EncryptOptions(
            keys=keys,
            key_mode=KeyMode.OR,
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
        ),
    )

    info = inspect_file(enc)
    assert info.key_mode == KeyMode.OR
    assert info.key_count == 3
    assert info.required_input_keys == 1

    # Every single key must decrypt independently
    for i, k in enumerate(keys):
        out = tmp_path / f"dec_{i}.png"
        decrypt_file(enc, out, DecryptOptions(keys=[k]))
        assert _sha256(out) == _sha256(src)

    # Wrong key fails cleanly and leaves no temp/output file
    bad_out = tmp_path / "bad.png"
    with pytest.raises(WrongKeyError):
        decrypt_file(enc, bad_out, DecryptOptions(keys=["wrong-password"]))
    assert not bad_out.exists()
    assert not list(tmp_path.glob(".codog_tmp_*"))


def test_and_mode_requires_all_keys_order_independent(tmp_path: Path) -> None:
    src = tmp_path / "vault.txt"
    enc = tmp_path / "quiet_cedar_9912"
    src.write_text("Top secret multi-custody payload!", encoding="utf-8")

    keys = ["custodian-A", "custodian-B", "custodian-C"]
    encrypt_file(
        src,
        enc,
        EncryptOptions(
            keys=keys,
            key_mode=KeyMode.AND,
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
        ),
    )

    info = inspect_file(enc)
    assert info.key_mode == KeyMode.AND
    assert info.key_count == 3
    assert info.required_input_keys == 3

    # Reverse order works (order-independent)
    dec1 = tmp_path / "dec1.txt"
    decrypt_file(enc, dec1, DecryptOptions(keys=["custodian-C", "custodian-A", "custodian-B"]))
    assert dec1.read_bytes() == src.read_bytes()

    # Missing a key raises InvalidConfigError
    with pytest.raises(InvalidConfigError):
        decrypt_file(enc, tmp_path / "dec_short.txt", DecryptOptions(keys=["custodian-A", "custodian-B"]))

    # Duplicate key raises InvalidConfigError
    with pytest.raises(InvalidConfigError):
        decrypt_file(
            enc,
            tmp_path / "dec_dup.txt",
            DecryptOptions(keys=["custodian-A", "custodian-A", "custodian-C"]),
        )

    # One wrong key fails with WrongKeyError
    with pytest.raises(WrongKeyError):
        decrypt_file(
            enc,
            tmp_path / "dec_wrong.txt",
            DecryptOptions(keys=["custodian-A", "custodian-B", "wrong-C"]),
        )


def test_tamper_header_payload_truncation_and_reorder(tmp_path: Path) -> None:
    src = tmp_path / "data.bin"
    enc = tmp_path / "enc_file"
    src.write_bytes(os.urandom(12_000))  # 3 chunks at 4096 bytes each

    encrypt_file(
        src,
        enc,
        EncryptOptions(
            keys=["k1", "k2"],
            key_mode=KeyMode.OR,
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
            chunk_size=4096,
        ),
    )
    info = inspect_file(enc)
    original = bytearray(enc.read_bytes())

    # 1. Flip 1 bit in header MAC -> TamperedHeaderError
    tampered_mac = bytearray(original)
    tampered_mac[info.header_size - 1] ^= 0x01
    p_mac = tmp_path / "tampered_mac"
    p_mac.write_bytes(tampered_mac)
    with pytest.raises(TamperedHeaderError):
        decrypt_file(p_mac, tmp_path / "out1", DecryptOptions(keys=["k1"]))

    # 2. Flip 1 bit in ciphertext body -> TamperedPayloadError + no output residue
    tampered_body = bytearray(original)
    tampered_body[info.header_size + 10] ^= 0x80
    p_body = tmp_path / "tampered_body"
    p_body.write_bytes(tampered_body)
    out2 = tmp_path / "out2"
    with pytest.raises(TamperedPayloadError):
        decrypt_file(p_body, out2, DecryptOptions(keys=["k1"]))
    assert not out2.exists()
    assert not list(tmp_path.glob(".codog_tmp_*"))

    # 3. Drop final chunk (truncation attack) -> TamperedPayloadError
    ct_chunk_len = 4096 + 16
    truncated = original[: info.header_size + ct_chunk_len]
    p_trunc = tmp_path / "truncated"
    p_trunc.write_bytes(truncated)
    with pytest.raises(TamperedPayloadError):
        decrypt_file(p_trunc, tmp_path / "out3", DecryptOptions(keys=["k1"]))

    # 4. Header only (0 payload bytes) -> TruncatedFileError
    p_empty_body = tmp_path / "empty_body"
    p_empty_body.write_bytes(original[: info.header_size])
    with pytest.raises(TruncatedFileError):
        decrypt_file(p_empty_body, tmp_path / "out4", DecryptOptions(keys=["k1"]))

    # 5. Swap chunk 0 and chunk 1 -> TamperedPayloadError
    c0_start = info.header_size
    c1_start = c0_start + ct_chunk_len
    c2_start = c1_start + ct_chunk_len
    swapped = (
        original[:c0_start]
        + original[c1_start:c2_start]
        + original[c0_start:c1_start]
        + original[c2_start:]
    )
    p_swap = tmp_path / "swapped"
    p_swap.write_bytes(swapped)
    with pytest.raises(TamperedPayloadError):
        decrypt_file(p_swap, tmp_path / "out5", DecryptOptions(keys=["k1"]))


def test_malicious_header_bounds_and_version_rejected(tmp_path: Path) -> None:
    # Not a codog file
    plain = tmp_path / "not_codog.txt"
    plain.write_text("hello world", encoding="utf-8")
    with pytest.raises(InvalidFormatError):
        inspect_file(plain)

    # Unsupported version
    bad_ver = tmp_path / "bad_ver"
    bad_ver.write_bytes(
        PREFIX_STRUCT.pack(
            b"CDG1", 99, 1, 1, 0, FAST_M_KIB, 1, 1, 4096, b"\x00" * 16, b"\x00" * 3, 1
        )
    )
    with pytest.raises(UnsupportedVersionError):
        inspect_file(bad_ver)

    # Malicious huge Argon2 memory (DoS protection: 2 GiB > 512 MiB cap)
    dos_hdr = tmp_path / "dos_hdr"
    dos_hdr.write_bytes(
        PREFIX_STRUCT.pack(
            b"CDG1", 1, 1, 1, 0, 2 * 1024 * 1024, 1, 1, 4096, b"\x00" * 16, b"\x00" * 3, 1
        )
    )
    with pytest.raises(CorruptedHeaderError):
        inspect_file(dos_hdr)


def test_cancellation_cleans_up_temp_files(tmp_path: Path) -> None:
    src = tmp_path / "large.bin"
    enc = tmp_path / "cancelled_out"
    src.write_bytes(os.urandom(300_000))

    cancel_event = threading.Event()
    calls = 0

    def on_progress(done: int, total: int) -> None:
        nonlocal calls
        calls += 1
        if calls >= 2:
            cancel_event.set()

    with pytest.raises(CancelledError):
        encrypt_file(
            src,
            enc,
            EncryptOptions(
                keys=["cancel-key"],
                key_mode=KeyMode.OR,
                argon2_m_kib=FAST_M_KIB,
                argon2_t_cost=FAST_T_COST,
                argon2_p_cost=FAST_P_COST,
                chunk_size=4096,
            ),
            progress_cb=on_progress,
            cancel_event=cancel_event,
        )

    assert not enc.exists()
    assert not list(tmp_path.glob(".codog_tmp_*"))

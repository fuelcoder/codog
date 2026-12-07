"""Comprehensive unit & security tests for codog v1 core encryption engine."""

from __future__ import annotations

import hashlib
import os
import struct
import threading
from pathlib import Path

import pytest

from codog_desktop.core import (
    KEYFILE_TOTAL_SIZE,
    CancelledError,
    CorruptedHeaderError,
    DecryptOptions,
    EncryptOptions,
    InvalidConfigError,
    InvalidFormatError,
    KeyFileMismatchError,
    KeyMode,
    TamperedHeaderError,
    TamperedPayloadError,
    TruncatedFileError,
    UnsupportedVersionError,
    WrongKeyError,
    decrypt_file,
    encrypt_file,
    export_key_file,
    inspect_file,
    inspect_key_file,
    wipe_bytearray,
)
from codog_desktop.core.format import PREFIX_STRUCT
from codog_desktop.core.keyfile import KEYFILE_HEADER_STRUCT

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
        (3616, 4096, True),         # near-full final chunk + padding
        (4094, 4096, True),         # chunk_size - 2 + padding (0-byte pad tail)
        (4095, 4096, True),         # chunk_size - 1 + padding (auto chunk_size adjustment)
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

    # Zero plaintext metadata check: original filename/ext must NOT appear in ciphertext
    raw_ct = enc.read_bytes()
    assert b"secret_report" not in raw_ct
    assert b".pdf" not in raw_ct

    info = inspect_file(enc)
    assert info.key_mode == KeyMode.OR
    assert info.key_count == 1
    assert info.required_input_keys == 1
    assert info.is_padded is enable_padding
    assert info.has_ext is True

    dec_base = tmp_path / "restored_auto"
    dec_res = decrypt_file(
        enc,
        dec_base,
        DecryptOptions(keys=["alpha-key-123"], auto_restore_extension=True),
    )
    assert dec_res.output_bytes == size
    assert dec_res.recovered_extension == "pdf"
    assert dec_res.output_path == tmp_path / "restored_auto.pdf"
    assert _sha256(dec_res.output_path) == _sha256(src)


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


@pytest.mark.parametrize("key_mode,keys", [
    (KeyMode.OR, ["single-master-key"]),
    (KeyMode.OR, ["key-1", "中文密钥-2"]),
    (KeyMode.AND, ["custodian-1", "custodian-2", "custodian-3"]),
])
def test_key_file_export_and_decrypt_roundtrip(
    tmp_path: Path, key_mode: KeyMode, keys: list[str]
) -> None:
    src = tmp_path / "confidential_plan.docx"
    enc = tmp_path / "amber_stream_01"
    kf_ext = tmp_path / "amber_stream_01.codogkey"
    kf_no_ext = tmp_path / "amber_stream_01_key"
    payload = os.urandom(24_576)
    src.write_bytes(payload)

    enc_res = encrypt_file(
        src,
        enc,
        EncryptOptions(
            keys=keys,
            key_mode=key_mode,
            enable_padding=True,
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
            chunk_size=4096,
            retain_fek=True,
        ),
    )
    assert enc_res.retained_fek is not None
    assert len(enc_res.header_mac) == 32

    try:
        export_key_file(
            output_path=kf_ext,
            fek=bytes(enc_res.retained_fek),
            target_header_mac=enc_res.header_mac,
            target_file_salt=enc_res.file_salt,
        )
        export_key_file(
            output_path=kf_no_ext,
            fek=bytes(enc_res.retained_fek),
            target_header_mac=enc_res.header_mac,
            target_file_salt=enc_res.file_salt,
        )
    finally:
        wipe_bytearray(enc_res.retained_fek)
    assert all(b == 0 for b in enc_res.retained_fek)

    # Fixed 116-byte size, zero original filename/extension/passphrase/file_salt leakage
    raw_kf = kf_ext.read_bytes()
    assert len(raw_kf) == KEYFILE_TOTAL_SIZE
    assert b"confidential_plan" not in raw_kf
    assert b".docx" not in raw_kf
    assert enc_res.file_salt not in raw_kf
    for k in keys:
        assert k.encode("utf-8") not in raw_kf

    kf_info = inspect_key_file(kf_ext)
    ct_info = inspect_file(enc)
    assert kf_info.version == 1
    assert kf_info.target_mac == ct_info.header_mac

    # Decrypt via .codogkey and extensionless key file (no passphrase needed)
    out1 = tmp_path / "restored1.docx"
    decrypt_file(enc, out1, DecryptOptions(key_file_path=kf_ext))
    assert out1.read_bytes() == payload

    out2 = tmp_path / "restored2.docx"
    decrypt_file(enc, out2, DecryptOptions(key_file_path=kf_no_ext))
    assert out2.read_bytes() == payload

    # Original passphrase(s) still work independently
    out3 = tmp_path / "restored3.docx"
    decrypt_keys = [keys[0]] if key_mode == KeyMode.OR else list(reversed(keys))
    decrypt_file(enc, out3, DecryptOptions(keys=decrypt_keys))
    assert out3.read_bytes() == payload


def test_key_file_security_errors(tmp_path: Path) -> None:
    src1 = tmp_path / "f1.bin"
    src2 = tmp_path / "f2.bin"
    enc1 = tmp_path / "enc1"
    enc2 = tmp_path / "enc2"
    src1.write_bytes(b"first file payload")
    src2.write_bytes(b"second file payload")

    res1 = encrypt_file(
        src1,
        enc1,
        EncryptOptions(
            keys=["k1"],
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
            retain_fek=True,
        ),
    )
    encrypt_file(
        src2,
        enc2,
        EncryptOptions(
            keys=["k2"],
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
        ),
    )
    assert res1.retained_fek is not None
    kf1 = tmp_path / "enc1.codogkey"
    try:
        export_key_file(
            output_path=kf1,
            fek=bytes(res1.retained_fek),
            target_header_mac=res1.header_mac,
            target_file_salt=res1.file_salt,
        )
    finally:
        wipe_bytearray(res1.retained_fek)

    # 1. Key file bound to enc1 cannot decrypt enc2 -> KeyFileMismatchError
    bad_out = tmp_path / "mismatch.out"
    with pytest.raises(KeyFileMismatchError):
        decrypt_file(enc2, bad_out, DecryptOptions(key_file_path=kf1))
    assert not bad_out.exists()

    # 2. Flip 1 bit in wrapped_fek -> CorruptedHeaderError (AEAD tag mismatch)
    kf_bytes = bytearray(kf1.read_bytes())
    kf_tampered = bytearray(kf_bytes)
    kf_tampered[-1] ^= 0x01
    kf_tampered_path = tmp_path / "tampered.codogkey"
    kf_tampered_path.write_bytes(kf_tampered)
    with pytest.raises(CorruptedHeaderError):
        decrypt_file(enc1, tmp_path / "tampered.out", DecryptOptions(key_file_path=kf_tampered_path))

    # 3. Flip 1 bit in key_salt (AAD + KEK) -> CorruptedHeaderError
    kf_salt_tampered = bytearray(kf_bytes)
    kf_salt_tampered[10] ^= 0x80
    kf_salt_path = tmp_path / "tampered_salt.codogkey"
    kf_salt_path.write_bytes(kf_salt_tampered)
    with pytest.raises(CorruptedHeaderError):
        decrypt_file(enc1, tmp_path / "tampered_salt.out", DecryptOptions(key_file_path=kf_salt_path))

    # 4. Flip 1 bit in ciphertext header MAC -> KeyFileMismatchError
    enc1_bad = bytearray(enc1.read_bytes())
    enc1_info = inspect_file(enc1)
    enc1_bad[enc1_info.header_size - 1] ^= 0x01
    enc1_bad_path = tmp_path / "enc1_bad"
    enc1_bad_path.write_bytes(enc1_bad)
    with pytest.raises(KeyFileMismatchError):
        decrypt_file(enc1_bad_path, tmp_path / "bad_hdr.out", DecryptOptions(key_file_path=kf1))

    # 5. Wrong magic / wrong length -> InvalidFormatError / CorruptedHeaderError
    bad_magic = tmp_path / "not_kf.codogkey"
    bad_magic.write_bytes(b"NOPE" + b"\x00" * (KEYFILE_TOTAL_SIZE - 4))
    with pytest.raises(InvalidFormatError):
        inspect_key_file(bad_magic)

    bad_len = tmp_path / "short.codogkey"
    bad_len.write_bytes(b"CDGK" + b"\x00" * 40)
    with pytest.raises(CorruptedHeaderError):
        inspect_key_file(bad_len)

    # 6. Unsupported version -> UnsupportedVersionError
    bad_ver = tmp_path / "bad_ver.codogkey"
    bad_ver.write_bytes(
        KEYFILE_HEADER_STRUCT.pack(b"CDGK", 99, 0, 0, b"\x00" * 16, b"\x00" * 12, b"\x00" * 32)
        + b"\x00" * 48
    )
    with pytest.raises(UnsupportedVersionError):
        inspect_key_file(bad_ver)


def test_encrypted_extension_variants_and_legacy_compat(tmp_path: Path) -> None:
    # 1. File without extension -> recovered_extension == "", no dot appended
    no_ext_src = tmp_path / "Makefile"
    no_ext_enc = tmp_path / "hidden_makefile"
    no_ext_src.write_bytes(b"all:\n\techo hi\n")
    encrypt_file(
        no_ext_src,
        no_ext_enc,
        EncryptOptions(
            keys=["k1"],
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
            store_extension=True,
        ),
    )
    dec_no_ext = decrypt_file(
        no_ext_enc,
        tmp_path / "out_make",
        DecryptOptions(keys=["k1"], auto_restore_extension=True),
    )
    assert dec_no_ext.recovered_extension == ""
    assert dec_no_ext.output_path == tmp_path / "out_make"
    assert dec_no_ext.output_path.read_bytes() == no_ext_src.read_bytes()

    # 2. Legacy store_extension=False file -> has_ext is False, recovered_extension is None
    leg_src = tmp_path / "old.png"
    leg_enc = tmp_path / "hidden_old"
    leg_src.write_bytes(b"legacy-payload")
    encrypt_file(
        leg_src,
        leg_enc,
        EncryptOptions(
            keys=["k1"],
            argon2_m_kib=FAST_M_KIB,
            argon2_t_cost=FAST_T_COST,
            argon2_p_cost=FAST_P_COST,
            store_extension=False,
        ),
    )
    assert inspect_file(leg_enc).has_ext is False
    dec_leg = decrypt_file(
        leg_enc,
        tmp_path / "out_old.png",
        DecryptOptions(keys=["k1"], auto_restore_extension=True),
    )
    assert dec_leg.recovered_extension is None
    assert dec_leg.output_path == tmp_path / "out_old.png"
    assert dec_leg.output_path.read_bytes() == leg_src.read_bytes()

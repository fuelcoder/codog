"""Encrypted key file codec (CDGK v1, fixed 116 bytes, passphrase-free) for codog."""

from __future__ import annotations

import os
import secrets
import struct
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .errors import (
    CorruptedHeaderError,
    InvalidConfigError,
    InvalidFormatError,
    KeyFileMismatchError,
    UnsupportedVersionError,
)
from .format import (
    HEADER_MAC_LEN,
    SALT_LEN,
    WRAP_NONCE_LEN,
    WRAPPED_FEK_LEN,
)
from .kdf import FEK_LEN, hkdf_sha256, wipe_bytearray

KEYFILE_MAGIC = b"CDGK"
KEYFILE_VERSION = 1
KEYFILE_HEADER_STRUCT = struct.Struct("<4sBBH16s12s32s")
KEYFILE_HEADER_SIZE = KEYFILE_HEADER_STRUCT.size  # 68 bytes
KEYFILE_TOTAL_SIZE = KEYFILE_HEADER_SIZE + WRAPPED_FEK_LEN  # 116 bytes

assert KEYFILE_HEADER_SIZE == 68, f"Expected 68-byte keyfile header, got {KEYFILE_HEADER_SIZE}"
assert KEYFILE_TOTAL_SIZE == 116, f"Expected 116-byte keyfile, got {KEYFILE_TOTAL_SIZE}"


@dataclass(frozen=True)
class KeyFileData:
    """Parsed CDGK v1 encrypted key file."""

    version: int
    key_salt: bytes
    wrap_nonce: bytes
    target_mac: bytes
    wrapped_fek: bytes
    raw_header: bytes  # First 68 bytes (used as AEAD AAD)


@dataclass(frozen=True)
class KeyFileInspectInfo:
    """Non-secret metadata parsed from a CDGK key file for UI validation."""

    version: int
    target_mac: bytes


def _derive_keyfile_kek(
    target_file_salt: bytes, target_header_mac: bytes, key_salt: bytes
) -> bytearray:
    """Derive AEAD KEK from target ciphertext's (file_salt || header_mac) and key_salt."""
    return hkdf_sha256(
        target_file_salt + target_header_mac,
        key_salt,
        b"codog-v1-keyfile-kek",
    )


def export_key_file(
    *,
    output_path: str | Path,
    fek: bytes | bytearray,
    target_header_mac: bytes,
    target_file_salt: bytes,
) -> Path:
    """AEAD-wrap FEK bound to target ciphertext (file_salt + header_mac) into a 116-byte CDGK v1 file."""
    if len(fek) != FEK_LEN:
        raise InvalidConfigError("Invalid FEK length")
    if len(target_header_mac) != HEADER_MAC_LEN:
        raise InvalidConfigError("Invalid target header MAC length")
    if len(target_file_salt) != SALT_LEN:
        raise InvalidConfigError("Invalid target file salt length")

    dst = Path(output_path)
    dst.parent.mkdir(parents=True, exist_ok=True)

    key_salt = os.urandom(SALT_LEN)
    wrap_nonce = os.urandom(WRAP_NONCE_LEN)
    raw_header = KEYFILE_HEADER_STRUCT.pack(
        KEYFILE_MAGIC,
        KEYFILE_VERSION,
        0,
        0,
        key_salt,
        wrap_nonce,
        target_header_mac,
    )

    kek: bytearray | None = None
    tmp_path: Path | None = None
    try:
        kek = _derive_keyfile_kek(target_file_salt, target_header_mac, key_salt)
        wrapped_fek = ChaCha20Poly1305(bytes(kek)).encrypt(wrap_nonce, bytes(fek), raw_header)

        tmp_path = dst.parent / f".codog_tmp_{secrets.token_hex(8)}.part"
        with tmp_path.open("wb") as fout:
            fout.write(raw_header)
            fout.write(wrapped_fek)
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp_path, dst)
        tmp_path = None
        return dst
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    finally:
        wipe_bytearray(kek)


def read_key_file(path: str | Path) -> KeyFileData:
    """Read and validate a 116-byte CDGK v1 key file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"密钥文件不存在: {file_path}")

    size = file_path.stat().st_size
    if size < 4:
        raise InvalidFormatError("不是有效的 codog 密钥文件（缺少 CDGK 魔数头）")
    if size != KEYFILE_TOTAL_SIZE:
        raw_head = file_path.read_bytes()[:4]
        if raw_head != KEYFILE_MAGIC:
            raise InvalidFormatError("不是有效的 codog 密钥文件（缺少 CDGK 魔数头）")
        raise CorruptedHeaderError(
            f"密钥文件长度异常（应为 {KEYFILE_TOTAL_SIZE} 字节，实际 {size} 字节）"
        )

    raw = file_path.read_bytes()
    raw_header = raw[:KEYFILE_HEADER_SIZE]
    wrapped_fek = raw[KEYFILE_HEADER_SIZE:]

    (
        magic,
        version,
        flags,
        reserved,
        key_salt,
        wrap_nonce,
        target_mac,
    ) = KEYFILE_HEADER_STRUCT.unpack(raw_header)

    if magic != KEYFILE_MAGIC:
        raise InvalidFormatError("不是有效的 codog 密钥文件（缺少 CDGK 魔数头）")
    if version != KEYFILE_VERSION:
        raise UnsupportedVersionError(f"不支持的密钥文件版本: {version}")
    if flags != 0 or reserved != 0:
        raise CorruptedHeaderError("密钥文件保留标志位异常")

    return KeyFileData(
        version=version,
        key_salt=key_salt,
        wrap_nonce=wrap_nonce,
        target_mac=target_mac,
        wrapped_fek=wrapped_fek,
        raw_header=raw_header,
    )


def inspect_key_file(path: str | Path) -> KeyFileInspectInfo:
    """Inspect a CDGK v1 key file without decrypting it."""
    data = read_key_file(path)
    return KeyFileInspectInfo(
        version=data.version,
        target_mac=data.target_mac,
    )


def unwrap_fek_from_key_file(
    *,
    key_file_path: str | Path,
    expected_target_mac: bytes,
    target_file_salt: bytes,
) -> bytearray:
    """Verify target MAC binding and decrypt the 32-byte FEK from a CDGK v1 key file."""
    kf = read_key_file(key_file_path)
    if not constant_time.bytes_eq(kf.target_mac, expected_target_mac):
        raise KeyFileMismatchError("该密钥文件与当前选中的密文文件不匹配")

    kek: bytearray | None = None
    try:
        kek = _derive_keyfile_kek(target_file_salt, expected_target_mac, kf.key_salt)
        try:
            plain_fek = ChaCha20Poly1305(bytes(kek)).decrypt(
                kf.wrap_nonce, kf.wrapped_fek, kf.raw_header
            )
        except InvalidTag as exc:
            raise CorruptedHeaderError("密钥文件校验失败（文件可能已损坏或被篡改）") from exc
        return bytearray(plain_fek)
    finally:
        wipe_bytearray(kek)

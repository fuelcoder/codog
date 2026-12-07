"""Binary header codec and validation for codog v1 (CDG1)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import BinaryIO

from .errors import (
    CorruptedHeaderError,
    InvalidConfigError,
    InvalidFormatError,
    UnsupportedVersionError,
)

MAGIC = b"CDG1"
VERSION = 1

FLAG_NONE = 0x00
FLAG_PADDED = 0x01
FLAG_HAS_EXT = 0x02
ALLOWED_FLAGS_MASK = FLAG_PADDED | FLAG_HAS_EXT

MIN_KEYS_OR = 1
MIN_KEYS_AND = 2
MAX_KEYS = 32

# Argon2id parameter safety bounds (DoS protection against malicious headers)
MIN_ARGON2_M_KIB = 8 * 1024       # 8 MiB
MAX_ARGON2_M_KIB = 512 * 1024     # 512 MiB
MIN_ARGON2_T_COST = 1
MAX_ARGON2_T_COST = 16
MIN_ARGON2_P_COST = 1
MAX_ARGON2_P_COST = 16

DEFAULT_ARGON2_M_KIB = 32 * 1024  # 32 MiB (mobile-friendly default)
DEFAULT_ARGON2_T_COST = 3
DEFAULT_ARGON2_P_COST = 2

MIN_CHUNK_SIZE = 4 * 1024         # 4 KiB
MAX_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
DEFAULT_CHUNK_SIZE = 64 * 1024    # 64 KiB

SALT_LEN = 16
PAYLOAD_NONCE_PREFIX_LEN = 3
WRAP_NONCE_LEN = 12
WRAPPED_FEK_LEN = 48  # 32B FEK + 16B Poly1305 tag
SLOT_SIZE = WRAP_NONCE_LEN + WRAPPED_FEK_LEN  # 60 bytes
HEADER_MAC_LEN = 32

PREFIX_STRUCT = struct.Struct("<4sBBBBIIII16s3sB")
PREFIX_SIZE = PREFIX_STRUCT.size  # 44 bytes
SLOT_STRUCT = struct.Struct("<12s48s")

assert PREFIX_SIZE == 44, f"Expected 44-byte prefix, got {PREFIX_SIZE}"
assert SLOT_STRUCT.size == 60, f"Expected 60-byte slot, got {SLOT_STRUCT.size}"


class KeyMode(IntEnum):
    """Multi-key decryption rule."""

    OR = 1   # Any single key out of N decrypts the file
    AND = 2  # All N keys are required (order-independent)


class SecurityLevel(IntEnum):
    """User-facing Argon2id presets."""

    STANDARD = 1  # 32 MiB, t=3, p=2 (fast on mobile & desktop)
    HIGH = 2      # 64 MiB, t=3, p=4
    EXTREME = 3   # 128 MiB, t=4, p=4

    def argon2_params(self) -> tuple[int, int, int]:
        """Return (memory_kib, t_cost, p_cost)."""
        if self is SecurityLevel.STANDARD:
            return (32 * 1024, 3, 2)
        if self is SecurityLevel.HIGH:
            return (64 * 1024, 3, 4)
        return (128 * 1024, 4, 4)


@dataclass(frozen=True)
class KeySlot:
    """Single wrapped FEK slot."""

    wrap_nonce: bytes  # 12 bytes
    wrapped_fek: bytes  # 48 bytes

    def encode(self) -> bytes:
        if len(self.wrap_nonce) != WRAP_NONCE_LEN or len(self.wrapped_fek) != WRAPPED_FEK_LEN:
            raise CorruptedHeaderError("Invalid key slot field length")
        return SLOT_STRUCT.pack(self.wrap_nonce, self.wrapped_fek)

    @classmethod
    def decode(cls, data: bytes) -> KeySlot:
        if len(data) != SLOT_SIZE:
            raise CorruptedHeaderError("Truncated key slot")
        wrap_nonce, wrapped_fek = SLOT_STRUCT.unpack(data)
        return cls(wrap_nonce=wrap_nonce, wrapped_fek=wrapped_fek)


@dataclass(frozen=True)
class Header:
    """Full parsed codog v1 binary header."""

    version: int
    key_mode: KeyMode
    key_count: int
    flags: int
    argon2_m_kib: int
    argon2_t_cost: int
    argon2_p_cost: int
    chunk_size: int
    file_salt: bytes
    payload_nonce_pfx: bytes
    slots: tuple[KeySlot, ...]
    header_mac: bytes

    @property
    def slot_count(self) -> int:
        return len(self.slots)

    @property
    def is_padded(self) -> bool:
        return bool(self.flags & FLAG_PADDED)

    @property
    def has_ext(self) -> bool:
        return bool(self.flags & FLAG_HAS_EXT)

    @property
    def total_size(self) -> int:
        return PREFIX_SIZE + SLOT_SIZE * self.slot_count + HEADER_MAC_LEN

    def encode_prefix(self) -> bytes:
        return PREFIX_STRUCT.pack(
            MAGIC,
            self.version,
            int(self.key_mode),
            self.key_count,
            self.flags,
            self.argon2_m_kib,
            self.argon2_t_cost,
            self.argon2_p_cost,
            self.chunk_size,
            self.file_salt,
            self.payload_nonce_pfx,
            self.slot_count,
        )

    def encode_without_mac(self) -> bytes:
        parts = [self.encode_prefix()]
        parts.extend(slot.encode() for slot in self.slots)
        return b"".join(parts)

    def encode(self) -> bytes:
        if len(self.header_mac) != HEADER_MAC_LEN:
            raise CorruptedHeaderError("Invalid header_mac length")
        return self.encode_without_mac() + self.header_mac


@dataclass(frozen=True)
class FileInspectInfo:
    """Safe, non-secret metadata parsed from a codog file header for UI rendering."""

    version: int
    key_mode: KeyMode
    key_count: int
    required_input_keys: int
    is_padded: bool
    argon2_m_kib: int
    argon2_t_cost: int
    argon2_p_cost: int
    chunk_size: int
    header_size: int
    file_size: int
    header_mac: bytes = b""
    has_ext: bool = False


def validate_header_params(
    *,
    key_mode: KeyMode,
    key_count: int,
    flags: int,
    argon2_m_kib: int,
    argon2_t_cost: int,
    argon2_p_cost: int,
    chunk_size: int,
    slot_count: int,
    from_untrusted: bool = False,
) -> None:
    """Validate protocol bounds; raises CorruptedHeaderError or InvalidConfigError."""
    err_cls = CorruptedHeaderError if from_untrusted else InvalidConfigError

    if flags & ~ALLOWED_FLAGS_MASK:
        raise err_cls(f"Unsupported header flags: 0x{flags:02x}")

    if key_mode == KeyMode.OR:
        if not (MIN_KEYS_OR <= key_count <= MAX_KEYS):
            raise err_cls(f"OR mode requires {MIN_KEYS_OR}..{MAX_KEYS} keys, got {key_count}")
        if slot_count != key_count:
            raise err_cls(f"OR mode slot_count ({slot_count}) must equal key_count ({key_count})")
    elif key_mode == KeyMode.AND:
        if not (MIN_KEYS_AND <= key_count <= MAX_KEYS):
            raise err_cls(f"AND mode requires {MIN_KEYS_AND}..{MAX_KEYS} keys, got {key_count}")
        if slot_count != 1:
            raise err_cls(f"AND mode slot_count must be 1, got {slot_count}")
    else:
        raise err_cls(f"Unknown key mode: {key_mode}")

    if not (MIN_ARGON2_M_KIB <= argon2_m_kib <= MAX_ARGON2_M_KIB):
        raise err_cls(
            f"argon2_m_kib ({argon2_m_kib}) out of allowed range [{MIN_ARGON2_M_KIB}, {MAX_ARGON2_M_KIB}]"
        )
    if not (MIN_ARGON2_T_COST <= argon2_t_cost <= MAX_ARGON2_T_COST):
        raise err_cls(
            f"argon2_t_cost ({argon2_t_cost}) out of allowed range [{MIN_ARGON2_T_COST}, {MAX_ARGON2_T_COST}]"
        )
    if not (MIN_ARGON2_P_COST <= argon2_p_cost <= MAX_ARGON2_P_COST):
        raise err_cls(
            f"argon2_p_cost ({argon2_p_cost}) out of allowed range [{MIN_ARGON2_P_COST}, {MAX_ARGON2_P_COST}]"
        )
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise err_cls(
            f"chunk_size ({chunk_size}) out of allowed range [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
        )


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        data = stream.read(remaining)
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def read_header(stream: BinaryIO) -> tuple[Header, bytes]:
    """Read and parse a codog v1 header from a binary stream.

    Returns (header, raw_header_without_mac).
    """
    prefix_bytes = _read_exact(stream, PREFIX_SIZE)
    if len(prefix_bytes) < len(MAGIC) or prefix_bytes[:4] != MAGIC:
        raise InvalidFormatError("Not a valid codog encrypted file (missing CDG1 magic header)")
    if len(prefix_bytes) < PREFIX_SIZE:
        raise CorruptedHeaderError("Encrypted file header is truncated")

    (
        _magic,
        version,
        raw_mode,
        key_count,
        flags,
        argon2_m_kib,
        argon2_t_cost,
        argon2_p_cost,
        chunk_size,
        file_salt,
        payload_nonce_pfx,
        slot_count,
    ) = PREFIX_STRUCT.unpack(prefix_bytes)

    if version != VERSION:
        raise UnsupportedVersionError(f"Unsupported codog format version: {version}")

    try:
        key_mode = KeyMode(raw_mode)
    except ValueError as exc:
        raise CorruptedHeaderError(f"Unknown key mode: {raw_mode}") from exc

    validate_header_params(
        key_mode=key_mode,
        key_count=key_count,
        flags=flags,
        argon2_m_kib=argon2_m_kib,
        argon2_t_cost=argon2_t_cost,
        argon2_p_cost=argon2_p_cost,
        chunk_size=chunk_size,
        slot_count=slot_count,
        from_untrusted=True,
    )

    slots_bytes_len = SLOT_SIZE * slot_count
    slots_raw = _read_exact(stream, slots_bytes_len)
    if len(slots_raw) != slots_bytes_len:
        raise CorruptedHeaderError("Encrypted file key slots are truncated")

    slots = tuple(
        KeySlot.decode(slots_raw[i * SLOT_SIZE : (i + 1) * SLOT_SIZE])
        for i in range(slot_count)
    )

    header_mac = _read_exact(stream, HEADER_MAC_LEN)
    if len(header_mac) != HEADER_MAC_LEN:
        raise CorruptedHeaderError("Encrypted file header MAC is truncated")

    header = Header(
        version=version,
        key_mode=key_mode,
        key_count=key_count,
        flags=flags,
        argon2_m_kib=argon2_m_kib,
        argon2_t_cost=argon2_t_cost,
        argon2_p_cost=argon2_p_cost,
        chunk_size=chunk_size,
        file_salt=file_salt,
        payload_nonce_pfx=payload_nonce_pfx,
        slots=slots,
        header_mac=header_mac,
    )
    raw_header_without_mac = prefix_bytes + slots_raw
    return header, raw_header_without_mac

"""Key derivation (Argon2id + HKDF-SHA256) and OR/AND multi-key FEK wrapping."""

from __future__ import annotations

import os
from collections.abc import Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import constant_time, hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import InvalidConfigError, TamperedHeaderError, WrongKeyError
from .format import (
    HEADER_MAC_LEN,
    MAX_KEYS,
    MIN_KEYS_AND,
    MIN_KEYS_OR,
    WRAP_NONCE_LEN,
    Header,
    KeyMode,
    KeySlot,
)

FEK_LEN = 32
KEY_LEN = 32


def wipe_bytearray(buf: bytearray | None) -> None:
    """Best-effort overwrite of mutable sensitive byte buffers."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def validate_keys_for_encrypt(keys: Sequence[str], key_mode: KeyMode) -> list[bytes]:
    """Validate and UTF-8 encode keys for encryption."""
    if not keys:
        raise InvalidConfigError("At least one key is required")

    encoded: list[bytes] = []
    seen: set[bytes] = set()
    for idx, key in enumerate(keys):
        if not isinstance(key, str) or len(key) == 0:
            raise InvalidConfigError(f"Key #{idx + 1} cannot be empty")
        raw = key.encode("utf-8")
        if raw in seen:
            raise InvalidConfigError("Duplicate keys are not allowed")
        seen.add(raw)
        encoded.append(raw)

    min_keys = MIN_KEYS_AND if key_mode == KeyMode.AND else MIN_KEYS_OR
    if not (min_keys <= len(encoded) <= MAX_KEYS):
        mode_name = "AND" if key_mode == KeyMode.AND else "OR"
        raise InvalidConfigError(
            f"{mode_name} mode requires between {min_keys} and {MAX_KEYS} distinct keys"
        )
    return encoded


def validate_keys_for_decrypt(keys: Sequence[str], header: Header) -> list[bytes]:
    """Validate and UTF-8 encode keys for decryption against a parsed header."""
    if not keys:
        raise InvalidConfigError("Please provide at least one decryption key")

    encoded: list[bytes] = []
    for idx, key in enumerate(keys):
        if not isinstance(key, str) or len(key) == 0:
            raise InvalidConfigError(f"Key #{idx + 1} cannot be empty")
        encoded.append(key.encode("utf-8"))

    if header.key_mode == KeyMode.OR:
        if len(encoded) != 1:
            raise InvalidConfigError("OR mode decryption expects exactly 1 key")
    elif header.key_mode == KeyMode.AND:
        if len(encoded) != header.key_count:
            raise InvalidConfigError(
                f"AND mode file requires exactly {header.key_count} keys, got {len(encoded)}"
            )
        if len(set(encoded)) != len(encoded):
            raise InvalidConfigError("AND mode keys must be distinct (duplicate key provided)")

    return encoded


def derive_argon2id(
    password_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int,
    iterations: int,
    parallelism: int,
) -> bytearray:
    """Derive a 32-byte key using Argon2id."""
    kdf = Argon2id(
        salt=salt,
        length=KEY_LEN,
        iterations=iterations,
        lanes=parallelism,
        memory_cost=memory_kib,
    )
    return bytearray(kdf.derive(password_bytes))


def hkdf_sha256(ikm: bytes | bytearray, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytearray:
    """Derive key material using HKDF-SHA256."""
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(bytes(ikm))
    return bytearray(derived)


def compute_header_mac(fek: bytes | bytearray, file_salt: bytes, raw_header_without_mac: bytes) -> bytes:
    """Compute the 32-byte HMAC-SHA256 over the unencrypted header prefix + slots."""
    mac_key = hkdf_sha256(fek, file_salt, b"codog-v1-header-mac", length=HEADER_MAC_LEN)
    try:
        h = hmac.HMAC(bytes(mac_key), hashes.SHA256())
        h.update(raw_header_without_mac)
        return h.finalize()
    finally:
        wipe_bytearray(mac_key)


def derive_payload_key(fek: bytes | bytearray, header_mac: bytes) -> bytearray:
    """Derive the per-file STREAM payload encryption key."""
    return hkdf_sha256(fek, header_mac, b"codog-v1-payload-key", length=KEY_LEN)


def wrap_fek_slots(
    *,
    fek: bytes | bytearray,
    encoded_keys: Sequence[bytes],
    key_mode: KeyMode,
    header_prefix: bytes,
    file_salt: bytes,
    argon2_m_kib: int,
    argon2_t_cost: int,
    argon2_p_cost: int,
) -> tuple[KeySlot, ...]:
    """Create wrapped FEK key slot(s) for either OR or AND mode."""
    if key_mode == KeyMode.OR:
        slots: list[KeySlot] = []
        for idx, key_bytes in enumerate(encoded_keys):
            master = derive_argon2id(
                key_bytes,
                file_salt,
                memory_kib=argon2_m_kib,
                iterations=argon2_t_cost,
                parallelism=argon2_p_cost,
            )
            kek: bytearray | None = None
            try:
                kek = hkdf_sha256(master, file_salt, b"codog-v1-or-slot-" + bytes([idx]))
                wrap_nonce = os.urandom(WRAP_NONCE_LEN)
                aad = header_prefix + bytes([idx])
                wrapped_fek = ChaCha20Poly1305(bytes(kek)).encrypt(wrap_nonce, bytes(fek), aad)
                slots.append(KeySlot(wrap_nonce=wrap_nonce, wrapped_fek=wrapped_fek))
            finally:
                wipe_bytearray(master)
                wipe_bytearray(kek)
        return tuple(slots)

    # AND mode: order-independent sorted Argon2id subkey combination
    subkeys: list[bytearray] = []
    combined: bytearray | None = None
    kek = None
    try:
        for key_bytes in encoded_keys:
            subkeys.append(
                derive_argon2id(
                    key_bytes,
                    file_salt,
                    memory_kib=argon2_m_kib,
                    iterations=argon2_t_cost,
                    parallelism=argon2_p_cost,
                )
            )
        sorted_subs = sorted(bytes(sk) for sk in subkeys)
        combined = bytearray(b"".join(sorted_subs))
        n = len(encoded_keys)
        kek = hkdf_sha256(combined, file_salt, b"codog-v1-and-kek-" + bytes([n]))
        wrap_nonce = os.urandom(WRAP_NONCE_LEN)
        aad = header_prefix + b"\x00"
        wrapped_fek = ChaCha20Poly1305(bytes(kek)).encrypt(wrap_nonce, bytes(fek), aad)
        return (KeySlot(wrap_nonce=wrap_nonce, wrapped_fek=wrapped_fek),)
    finally:
        for sk in subkeys:
            wipe_bytearray(sk)
        wipe_bytearray(combined)
        wipe_bytearray(kek)


def unwrap_fek(
    *,
    header: Header,
    raw_header_without_mac: bytes,
    encoded_keys: Sequence[bytes],
) -> bytearray:
    """Unwrap FEK from header slot(s) and verify header MAC in constant time."""
    header_prefix = raw_header_without_mac[:44]
    fek: bytearray | None = None

    if header.key_mode == KeyMode.OR:
        master = derive_argon2id(
            encoded_keys[0],
            header.file_salt,
            memory_kib=header.argon2_m_kib,
            iterations=header.argon2_t_cost,
            parallelism=header.argon2_p_cost,
        )
        try:
            for idx, slot in enumerate(header.slots):
                kek = hkdf_sha256(master, header.file_salt, b"codog-v1-or-slot-" + bytes([idx]))
                try:
                    aad = header_prefix + bytes([idx])
                    plain_fek = ChaCha20Poly1305(bytes(kek)).decrypt(
                        slot.wrap_nonce, slot.wrapped_fek, aad
                    )
                    fek = bytearray(plain_fek)
                    break
                except InvalidTag:
                    continue
                finally:
                    wipe_bytearray(kek)
        finally:
            wipe_bytearray(master)

        if fek is None:
            raise WrongKeyError("Incorrect decryption key")
    else:
        subkeys: list[bytearray] = []
        combined: bytearray | None = None
        kek = None
        try:
            for key_bytes in encoded_keys:
                subkeys.append(
                    derive_argon2id(
                        key_bytes,
                        header.file_salt,
                        memory_kib=header.argon2_m_kib,
                        iterations=header.argon2_t_cost,
                        parallelism=header.argon2_p_cost,
                    )
                )
            sorted_subs = sorted(bytes(sk) for sk in subkeys)
            combined = bytearray(b"".join(sorted_subs))
            kek = hkdf_sha256(
                combined,
                header.file_salt,
                b"codog-v1-and-kek-" + bytes([header.key_count]),
            )
            slot = header.slots[0]
            aad = header_prefix + b"\x00"
            try:
                plain_fek = ChaCha20Poly1305(bytes(kek)).decrypt(
                    slot.wrap_nonce, slot.wrapped_fek, aad
                )
            except InvalidTag as exc:
                raise WrongKeyError("Incorrect key combination") from exc
            fek = bytearray(plain_fek)
        finally:
            for sk in subkeys:
                wipe_bytearray(sk)
            wipe_bytearray(combined)
            wipe_bytearray(kek)

    if len(fek) != FEK_LEN:
        wipe_bytearray(fek)
        raise TamperedHeaderError("Unwrapped FEK has invalid length")

    expected_mac = compute_header_mac(fek, header.file_salt, raw_header_without_mac)
    if not constant_time.bytes_eq(expected_mac, header.header_mac):
        wipe_bytearray(fek)
        raise TamperedHeaderError("Header integrity check failed (MAC mismatch)")

    return fek

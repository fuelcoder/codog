"""Streaming ChaCha20-Poly1305 file encryption and decryption engine for codog v1."""

from __future__ import annotations

import os
import secrets
import struct
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .errors import (
    CancelledError,
    InvalidConfigError,
    TamperedPayloadError,
    TruncatedFileError,
)
from .format import (
    DEFAULT_ARGON2_M_KIB,
    DEFAULT_ARGON2_P_COST,
    DEFAULT_ARGON2_T_COST,
    DEFAULT_CHUNK_SIZE,
    FLAG_NONE,
    FLAG_PADDED,
    PAYLOAD_NONCE_PREFIX_LEN,
    SALT_LEN,
    VERSION,
    FileInspectInfo,
    Header,
    KeyMode,
    read_header,
    validate_header_params,
)
from .kdf import (
    FEK_LEN,
    compute_header_mac,
    derive_payload_key,
    unwrap_fek,
    validate_keys_for_decrypt,
    validate_keys_for_encrypt,
    wipe_bytearray,
    wrap_fek_slots,
)

TAG_LEN = 16
CHUNK_META_STRUCT = struct.Struct("<QB")
PAD_LEN_STRUCT = struct.Struct("<H")
MIN_PAD_BYTES = 128
MAX_PAD_BYTES = 4096

ProgressCallback = Callable[[int, int], None]


@dataclass(frozen=True)
class EncryptOptions:
    """Configuration for a file encryption job."""

    keys: Sequence[str]
    key_mode: KeyMode = KeyMode.OR
    enable_padding: bool = False
    argon2_m_kib: int = DEFAULT_ARGON2_M_KIB
    argon2_t_cost: int = DEFAULT_ARGON2_T_COST
    argon2_p_cost: int = DEFAULT_ARGON2_P_COST
    chunk_size: int = DEFAULT_CHUNK_SIZE


@dataclass(frozen=True)
class EncryptResult:
    """Summary returned upon successful encryption."""

    output_path: Path
    input_bytes: int
    output_bytes: int
    key_mode: KeyMode
    key_count: int
    is_padded: bool


@dataclass(frozen=True)
class DecryptOptions:
    """Configuration for a file decryption job."""

    keys: Sequence[str]


@dataclass(frozen=True)
class DecryptResult:
    """Summary returned upon successful decryption."""

    output_path: Path
    input_bytes: int
    output_bytes: int
    key_mode: KeyMode
    key_count: int


def _read_exact_or_eof(stream: BinaryIO, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        data = stream.read(remaining)
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _check_cancel(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise CancelledError("Operation cancelled by user")


def _make_temp_path(output_path: Path) -> Path:
    return output_path.parent / f".codog_tmp_{secrets.token_hex(8)}.part"


def _cleanup_file(path: Path | None) -> None:
    if path is None:
        return
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass


def inspect_file(path: str | Path) -> FileInspectInfo:
    """Inspect a codog encrypted file header without decrypting payload."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    file_size = file_path.stat().st_size
    with file_path.open("rb") as fin:
        header, _ = read_header(fin)

    required_input_keys = 1 if header.key_mode == KeyMode.OR else header.key_count
    return FileInspectInfo(
        version=header.version,
        key_mode=header.key_mode,
        key_count=header.key_count,
        required_input_keys=required_input_keys,
        is_padded=header.is_padded,
        argon2_m_kib=header.argon2_m_kib,
        argon2_t_cost=header.argon2_t_cost,
        argon2_p_cost=header.argon2_p_cost,
        chunk_size=header.chunk_size,
        header_size=header.total_size,
        file_size=file_size,
    )


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    options: EncryptOptions,
    *,
    progress_cb: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> EncryptResult:
    """Stream-encrypt a file into the zero-metadata codog v1 binary format."""
    src = Path(input_path)
    dst = Path(output_path)

    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")
    if src.resolve() == dst.resolve():
        raise InvalidConfigError("Output path must be different from input path")

    encoded_keys = validate_keys_for_encrypt(options.keys, options.key_mode)
    key_count = len(encoded_keys)
    slot_count = key_count if options.key_mode == KeyMode.OR else 1
    flags = FLAG_PADDED if options.enable_padding else FLAG_NONE

    validate_header_params(
        key_mode=options.key_mode,
        key_count=key_count,
        flags=flags,
        argon2_m_kib=options.argon2_m_kib,
        argon2_t_cost=options.argon2_t_cost,
        argon2_p_cost=options.argon2_p_cost,
        chunk_size=options.chunk_size,
        slot_count=slot_count,
        from_untrusted=False,
    )

    dst.parent.mkdir(parents=True, exist_ok=True)
    input_size = src.stat().st_size
    if progress_cb is not None:
        progress_cb(0, input_size)

    _check_cancel(cancel_event)

    fek = bytearray(os.urandom(FEK_LEN))
    payload_key: bytearray | None = None
    tmp_path: Path | None = None

    try:
        file_salt = os.urandom(SALT_LEN)
        payload_nonce_pfx = os.urandom(PAYLOAD_NONCE_PREFIX_LEN)

        # Build temporary header object to encode the 44-byte prefix deterministically
        draft_header = Header(
            version=VERSION,
            key_mode=options.key_mode,
            key_count=key_count,
            flags=flags,
            argon2_m_kib=options.argon2_m_kib,
            argon2_t_cost=options.argon2_t_cost,
            argon2_p_cost=options.argon2_p_cost,
            chunk_size=options.chunk_size,
            file_salt=file_salt,
            payload_nonce_pfx=payload_nonce_pfx,
            slots=(),
            header_mac=b"\x00" * 32,
        )
        # Prefix uses actual slot_count, so compute prefix with a dummy tuple of exact length
        # or directly pack with PREFIX_STRUCT
        from .format import PREFIX_STRUCT

        header_prefix = PREFIX_STRUCT.pack(
            b"CDG1",
            VERSION,
            int(options.key_mode),
            key_count,
            flags,
            options.argon2_m_kib,
            options.argon2_t_cost,
            options.argon2_p_cost,
            options.chunk_size,
            file_salt,
            payload_nonce_pfx,
            slot_count,
        )
        del draft_header

        _check_cancel(cancel_event)
        slots = wrap_fek_slots(
            fek=fek,
            encoded_keys=encoded_keys,
            key_mode=options.key_mode,
            header_prefix=header_prefix,
            file_salt=file_salt,
            argon2_m_kib=options.argon2_m_kib,
            argon2_t_cost=options.argon2_t_cost,
            argon2_p_cost=options.argon2_p_cost,
        )
        raw_header_without_mac = header_prefix + b"".join(s.encode() for s in slots)
        header_mac = compute_header_mac(fek, file_salt, raw_header_without_mac)
        payload_key = derive_payload_key(fek, header_mac)

        aead = ChaCha20Poly1305(bytes(payload_key))
        chunk_size = options.chunk_size
        tmp_path = _make_temp_path(dst)

        def encrypt_chunk(chunk_idx: int, is_final: bool, pt: bytes) -> bytes:
            meta = CHUNK_META_STRUCT.pack(chunk_idx, 1 if is_final else 0)
            nonce = payload_nonce_pfx + meta
            aad = header_mac + meta
            return aead.encrypt(nonce, pt, aad)

        processed = 0
        chunk_idx = 0

        with src.open("rb") as fin, tmp_path.open("wb") as fout:
            fout.write(raw_header_without_mac)
            fout.write(header_mac)

            buf = _read_exact_or_eof(fin, chunk_size)
            if len(buf) == 0:
                _check_cancel(cancel_event)
                if options.enable_padding:
                    max_pad = min(MAX_PAD_BYTES, chunk_size - 2)
                    pad_len = secrets.randbelow(max_pad - MIN_PAD_BYTES + 1) + MIN_PAD_BYTES
                    pt = os.urandom(pad_len) + PAD_LEN_STRUCT.pack(pad_len)
                else:
                    pt = b""
                fout.write(encrypt_chunk(0, True, pt))
            else:
                while True:
                    _check_cancel(cancel_event)
                    lookahead = _read_exact_or_eof(fin, 1)
                    if len(lookahead) > 0:
                        fout.write(encrypt_chunk(chunk_idx, False, buf))
                        processed += len(buf)
                        if progress_cb is not None:
                            progress_cb(processed, input_size)
                        chunk_idx += 1
                        rest = _read_exact_or_eof(fin, chunk_size - 1)
                        buf = lookahead + rest
                    else:
                        if not options.enable_padding:
                            fout.write(encrypt_chunk(chunk_idx, True, buf))
                        else:
                            max_pad = min(MAX_PAD_BYTES, chunk_size - 2)
                            pad_len = (
                                secrets.randbelow(max_pad - MIN_PAD_BYTES + 1) + MIN_PAD_BYTES
                            )
                            pad_tail = os.urandom(pad_len) + PAD_LEN_STRUCT.pack(pad_len)
                            if len(buf) + len(pad_tail) <= chunk_size:
                                fout.write(encrypt_chunk(chunk_idx, True, buf + pad_tail))
                            else:
                                fout.write(encrypt_chunk(chunk_idx, False, buf))
                                chunk_idx += 1
                                fout.write(encrypt_chunk(chunk_idx, True, pad_tail))
                        processed += len(buf)
                        if progress_cb is not None:
                            progress_cb(processed, input_size)
                        break

            fout.flush()
            os.fsync(fout.fileno())

        os.replace(tmp_path, dst)
        tmp_path = None
        output_size = dst.stat().st_size

        return EncryptResult(
            output_path=dst,
            input_bytes=input_size,
            output_bytes=output_size,
            key_mode=options.key_mode,
            key_count=key_count,
            is_padded=options.enable_padding,
        )
    except Exception:
        _cleanup_file(tmp_path)
        raise
    finally:
        wipe_bytearray(fek)
        wipe_bytearray(payload_key)


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    options: DecryptOptions,
    *,
    progress_cb: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> DecryptResult:
    """Stream-decrypt a codog v1 encrypted file."""
    src = Path(input_path)
    dst = Path(output_path)

    if not src.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {src}")
    if src.resolve() == dst.resolve():
        raise InvalidConfigError("Output path must be different from input path")

    input_size = src.stat().st_size
    if progress_cb is not None:
        progress_cb(0, input_size)

    _check_cancel(cancel_event)

    fek: bytearray | None = None
    payload_key: bytearray | None = None
    tmp_path: Path | None = None

    try:
        with src.open("rb") as fin:
            header, raw_header_without_mac = read_header(fin)
            encoded_keys = validate_keys_for_decrypt(options.keys, header)

            _check_cancel(cancel_event)
            fek = unwrap_fek(
                header=header,
                raw_header_without_mac=raw_header_without_mac,
                encoded_keys=encoded_keys,
            )
            payload_key = derive_payload_key(fek, header.header_mac)

            aead = ChaCha20Poly1305(bytes(payload_key))
            ct_chunk_len = header.chunk_size + TAG_LEN

            dst.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = _make_temp_path(dst)

            processed = header.total_size
            chunk_idx = 0
            output_bytes = 0

            with tmp_path.open("wb") as fout:
                ct_buf = _read_exact_or_eof(fin, ct_chunk_len)
                if len(ct_buf) == 0:
                    raise TruncatedFileError("Encrypted file has no payload data")

                while True:
                    _check_cancel(cancel_event)
                    lookahead = _read_exact_or_eof(fin, 1)
                    is_final = len(lookahead) == 0

                    if not is_final and len(ct_buf) != ct_chunk_len:
                        raise TamperedPayloadError("Unexpected short ciphertext chunk before EOF")

                    meta = CHUNK_META_STRUCT.pack(chunk_idx, 1 if is_final else 0)
                    nonce = header.payload_nonce_pfx + meta
                    aad = header.header_mac + meta
                    try:
                        pt = aead.decrypt(nonce, ct_buf, aad)
                    except InvalidTag as exc:
                        raise TamperedPayloadError(
                            f"Payload authentication failed at chunk {chunk_idx} "
                            "(file may be corrupted, tampered, or truncated)"
                        ) from exc

                    if is_final and header.is_padded:
                        if len(pt) < 2:
                            raise TamperedPayloadError("Invalid padded final chunk")
                        pad_len = PAD_LEN_STRUCT.unpack(pt[-2:])[0]
                        if pad_len + 2 > len(pt):
                            raise TamperedPayloadError("Invalid padding length in final chunk")
                        pt = pt[: len(pt) - 2 - pad_len]

                    if pt:
                        fout.write(pt)
                        output_bytes += len(pt)

                    processed += len(ct_buf)
                    if progress_cb is not None:
                        progress_cb(min(processed, input_size), input_size)

                    if is_final:
                        break

                    chunk_idx += 1
                    rest = _read_exact_or_eof(fin, ct_chunk_len - 1)
                    ct_buf = lookahead + rest

                fout.flush()
                os.fsync(fout.fileno())

        os.replace(tmp_path, dst)
        tmp_path = None

        return DecryptResult(
            output_path=dst,
            input_bytes=input_size,
            output_bytes=output_bytes,
            key_mode=header.key_mode,
            key_count=header.key_count,
        )
    except Exception:
        _cleanup_file(tmp_path)
        raise
    finally:
        wipe_bytearray(fek)
        wipe_bytearray(payload_key)

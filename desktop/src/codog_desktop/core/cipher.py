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
from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .errors import (
    CancelledError,
    InvalidConfigError,
    TamperedHeaderError,
    TamperedPayloadError,
    TruncatedFileError,
)
from .format import (
    DEFAULT_ARGON2_M_KIB,
    DEFAULT_ARGON2_P_COST,
    DEFAULT_ARGON2_T_COST,
    DEFAULT_CHUNK_SIZE,
    FLAG_HAS_EXT,
    FLAG_NONE,
    FLAG_PADDED,
    MAX_CHUNK_SIZE,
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
from .keyfile import unwrap_fek_from_key_file
from .naming import normalize_extension, resolve_unique_output_path

TAG_LEN = 16
CHUNK_META_STRUCT = struct.Struct("<QB")
PAD_LEN_STRUCT = struct.Struct("<H")
MIN_PAD_BYTES = 128
MAX_PAD_BYTES = 4096
MAX_EXT_BYTES = 32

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
    retain_fek: bool = False
    store_extension: bool = True
    original_extension: str | None = None


@dataclass(frozen=True)
class EncryptResult:
    """Summary returned upon successful encryption."""

    output_path: Path
    input_bytes: int
    output_bytes: int
    key_mode: KeyMode
    key_count: int
    is_padded: bool
    header_mac: bytes = b""
    file_salt: bytes = b""
    argon2_m_kib: int = DEFAULT_ARGON2_M_KIB
    argon2_t_cost: int = DEFAULT_ARGON2_T_COST
    argon2_p_cost: int = DEFAULT_ARGON2_P_COST
    retained_fek: bytearray | None = None


@dataclass(frozen=True)
class DecryptOptions:
    """Configuration for a file decryption job (passphrase(s) OR encrypted key file)."""

    keys: Sequence[str] = ()
    key_file_path: str | Path | None = None
    auto_restore_extension: bool = False


@dataclass(frozen=True)
class DecryptResult:
    """Summary returned upon successful decryption."""

    output_path: Path
    input_bytes: int
    output_bytes: int
    key_mode: KeyMode
    key_count: int
    recovered_extension: str | None = None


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


def _encode_ext_prefix(ext: str) -> bytes:
    cleaned = normalize_extension(ext)
    while len(cleaned.encode("utf-8")) > MAX_EXT_BYTES:
        cleaned = cleaned[:-1]
    raw = cleaned.encode("utf-8")
    return bytes([len(raw)]) + raw


def _make_pad_tail(max_avail: int) -> bytes:
    """Build random padding bytes + u16_le(pad_len) fitting within max_avail + 2 bytes."""
    max_pad = min(MAX_PAD_BYTES, max_avail)
    min_pad = MIN_PAD_BYTES if max_pad >= MIN_PAD_BYTES else 0
    pad_len = secrets.randbelow(max_pad - min_pad + 1) + min_pad
    return os.urandom(pad_len) + PAD_LEN_STRUCT.pack(pad_len)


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
        header_mac=header.header_mac,
        has_ext=header.has_ext,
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
    ext_prefix = b""
    if options.store_extension:
        flags |= FLAG_HAS_EXT
        raw_ext = (
            options.original_extension if options.original_extension is not None else src.suffix
        )
        ext_prefix = _encode_ext_prefix(raw_ext)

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
    stream_size = len(ext_prefix) + input_size
    chunk_size = options.chunk_size
    if options.enable_padding and stream_size > 0:
        # Ensure the final partial chunk always has >= 2 bytes room for u16_le(pad_len),
        # since all non-final chunks in CDG1 must be exactly chunk_size bytes.
        while (stream_size % chunk_size) == chunk_size - 1:
            chunk_size = (
                chunk_size + 4096 if chunk_size + 4096 <= MAX_CHUNK_SIZE else chunk_size - 1
            )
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
            chunk_size,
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

            first_file_part = _read_exact_or_eof(fin, chunk_size - len(ext_prefix))
            buf = ext_prefix + first_file_part
            if len(buf) == 0:
                _check_cancel(cancel_event)
                pt = _make_pad_tail(chunk_size - 2) if options.enable_padding else b""
                fout.write(encrypt_chunk(0, True, pt))
            else:
                while True:
                    _check_cancel(cancel_event)
                    lookahead = _read_exact_or_eof(fin, 1)
                    if len(lookahead) > 0:
                        fout.write(encrypt_chunk(chunk_idx, False, buf))
                        file_bytes_in_chunk = len(buf) - (len(ext_prefix) if chunk_idx == 0 else 0)
                        processed += max(0, file_bytes_in_chunk)
                        if progress_cb is not None:
                            progress_cb(min(processed, input_size), input_size)
                        chunk_idx += 1
                        rest = _read_exact_or_eof(fin, chunk_size - 1)
                        buf = lookahead + rest
                    else:
                        if not options.enable_padding:
                            fout.write(encrypt_chunk(chunk_idx, True, buf))
                        elif len(buf) == chunk_size:
                            fout.write(encrypt_chunk(chunk_idx, False, buf))
                            chunk_idx += 1
                            fout.write(encrypt_chunk(chunk_idx, True, _make_pad_tail(chunk_size - 2)))
                        else:
                            avail = chunk_size - len(buf) - 2
                            pad_tail = _make_pad_tail(avail)
                            fout.write(encrypt_chunk(chunk_idx, True, buf + pad_tail))
                        file_bytes_in_chunk = len(buf) - (len(ext_prefix) if chunk_idx == 0 else 0)
                        processed += max(0, file_bytes_in_chunk)
                        if progress_cb is not None:
                            progress_cb(min(processed, input_size), input_size)
                        break

            fout.flush()
            os.fsync(fout.fileno())

        os.replace(tmp_path, dst)
        tmp_path = None
        output_size = dst.stat().st_size

        retained_fek = bytearray(fek) if options.retain_fek else None

        return EncryptResult(
            output_path=dst,
            input_bytes=input_size,
            output_bytes=output_size,
            key_mode=options.key_mode,
            key_count=key_count,
            is_padded=options.enable_padding,
            header_mac=header_mac,
            file_salt=file_salt,
            argon2_m_kib=options.argon2_m_kib,
            argon2_t_cost=options.argon2_t_cost,
            argon2_p_cost=options.argon2_p_cost,
            retained_fek=retained_fek,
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

            _check_cancel(cancel_event)
            if options.key_file_path is not None:
                fek = unwrap_fek_from_key_file(
                    key_file_path=options.key_file_path,
                    expected_target_mac=header.header_mac,
                    target_file_salt=header.file_salt,
                )
                expected_mac = compute_header_mac(fek, header.file_salt, raw_header_without_mac)
                if not constant_time.bytes_eq(expected_mac, header.header_mac):
                    raise TamperedHeaderError("Header integrity check failed (MAC mismatch)")
            else:
                encoded_keys = validate_keys_for_decrypt(options.keys, header)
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
            recovered_ext: str | None = None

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

                    if chunk_idx == 0 and header.has_ext:
                        if len(pt) < 1:
                            raise TamperedPayloadError("Missing encrypted extension metadata")
                        ext_len = pt[0]
                        if ext_len > MAX_EXT_BYTES or 1 + ext_len > len(pt):
                            raise TamperedPayloadError("Invalid encrypted extension metadata length")
                        try:
                            raw_ext = pt[1 : 1 + ext_len].decode("utf-8")
                        except UnicodeDecodeError as exc:
                            raise TamperedPayloadError("Corrupted encrypted extension metadata") from exc
                        recovered_ext = normalize_extension(raw_ext)
                        pt = pt[1 + ext_len :]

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

        final_dst = dst
        if options.auto_restore_extension and recovered_ext:
            if not dst.name.lower().endswith(f".{recovered_ext.lower()}"):
                candidate = resolve_unique_output_path(
                    dst.parent, dst.name, extension=recovered_ext
                )
                if candidate.resolve() != src.resolve():
                    final_dst = candidate

        os.replace(tmp_path, final_dst)
        tmp_path = None

        return DecryptResult(
            output_path=final_dst,
            input_bytes=input_size,
            output_bytes=output_bytes,
            key_mode=header.key_mode,
            key_count=header.key_count,
            recovered_extension=recovered_ext,
        )
    except Exception:
        _cleanup_file(tmp_path)
        raise
    finally:
        wipe_bytearray(fek)
        wipe_bytearray(payload_key)

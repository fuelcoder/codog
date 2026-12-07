# codog v1 Binary Protocol Specification

Version: `1` (`0x01`)  
Status: Normative (Single Source of Truth for Desktop Python & Mobile Flutter implementations)

---

## 1. Design Goals

- **Zero Plaintext Metadata**: Ciphertext headers MUST NOT store original filenames, original extensions, timestamps, or OS identifiers in plaintext. Optionally (`FLAG_HAS_EXT = 0x02`), the normalized original file extension (never the filename stem) may be encrypted inside the AEAD payload prefix so decryption can restore it automatically.
- **Dual Multi-Key Modes**:
  - `OR` (`0x01`): Any single valid key out of `N` (`1 <= N <= 32`) decrypts the file.
  - `AND` (`0x02`): All `N` (`2 <= N <= 32`) keys are required to decrypt the file (order-independent).
- **Streaming AEAD**: Constant low-memory chunked encryption (`ChaCha20-Poly1305`, RFC 8439) suitable for multi-GB files, resistant to tampering, chunk reordering, and truncation.
- **Optional Size-Hiding Padding**: Optional authenticated random tail padding on the final chunk to obscure exact plaintext size.
- **Cross-Platform Interoperability**: All multi-byte integers are unsigned **Little-Endian**. Python (Windows/macOS) and Dart/Flutter (Android/iOS) implementations MUST be byte-for-byte interoperable.

---

## 2. Binary Layout

### 2.1 Fixed Header Prefix (44 bytes)

| Offset | Size | Field | Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| 0 | 4 | `magic` | `bytes` | ASCII `"CDG1"` (`43 44 47 31`) |
| 4 | 1 | `version` | `u8` | Must be `0x01` |
| 5 | 1 | `key_mode` | `u8` | `0x01` = OR, `0x02` = AND |
| 6 | 1 | `key_count` | `u8` | Number of keys `N` (`1..=32` for OR; `2..=32` for AND) |
| 7 | 1 | `flags` | `u8` | Bitmask: bit 0 (`0x01`) = `FLAG_PADDED`, bit 1 (`0x02`) = `FLAG_HAS_EXT`; bits 2..7 MUST be `0` |
| 8 | 4 | `argon2_m_kib` | `u32 LE` | Argon2id memory cost in KiB (default `32768`; valid `8192..=524288`) |
| 12 | 4 | `argon2_t_cost` | `u32 LE` | Argon2id time iterations (default `3`; valid `1..=16`) |
| 16 | 4 | `argon2_p_cost` | `u32 LE` | Argon2id parallelism lanes (default `2`; valid `1..=16`) |
| 20 | 4 | `chunk_size` | `u32 LE` | Plaintext chunk size in bytes (default `65536`; valid `4096..=4194304`) |
| 24 | 16 | `file_salt` | `bytes` | Per-file CSPRNG random salt |
| 40 | 3 | `payload_nonce_pfx` | `bytes` | Per-file CSPRNG random 3-byte STREAM nonce prefix |
| 43 | 1 | `slot_count` | `u8` | `S`: MUST equal `key_count` in OR mode, and `1` in AND mode |

> **DoS Protection**: Decoders MUST reject headers where `argon2_m_kib`, `argon2_t_cost`, `argon2_p_cost`, `chunk_size`, `key_count`, `slot_count`, or `flags` fall outside the valid bounds above before allocating memory or running Argon2id.

### 2.2 Key Slots (`60 * S` bytes, starting at offset 44)

Each slot `i` (`0 <= i < S`) is exactly **60 bytes**:

| Offset (relative) | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| 0 | 12 | `wrap_nonce` | CSPRNG random 12-byte ChaCha20-Poly1305 nonce |
| 12 | 48 | `wrapped_fek` | `ChaCha20-Poly1305(KEK_i, wrap_nonce, FEK, aad)` (32B ciphertext + 16B tag) |

Where `aad = header[0..44] || u8(i)` (45 bytes).

### 2.3 Header MAC (32 bytes, starting at offset `44 + 60 * S`)

Let `raw_header = header[0 .. 44 + 60 * S]`.

```text
header_mac_key = HKDF-SHA256(
    ikm  = FEK,
    salt = file_salt,
    info = b"codog-v1-header-mac",
    len  = 32
)
header_mac = HMAC-SHA256(key = header_mac_key, msg = raw_header)
```

Total header size: `44 + 60 * S + 32 = 76 + 60 * S` bytes.

---

## 3. Key Derivation & Wrapping

All keys are UTF-8 encoded byte sequences (`password.encode("utf-8")`). Empty keys are forbidden. Duplicate keys are forbidden during encryption (and rejected in AND mode during decryption).

### 3.1 Argon2id Base Derivation

For any key `K`:

```text
derived = Argon2id(
    password    = UTF8(K),
    salt        = file_salt,
    memory_kib  = argon2_m_kib,
    iterations  = argon2_t_cost,
    parallelism = argon2_p_cost,
    hash_len    = 32
)
```

### 3.2 OR Mode (`key_mode = 0x01`, `S = N`)

- **Encryption**:
  For each key `K_i` (`i = 0 .. N-1`):
  ```text
  master_i = Argon2id(K_i, file_salt, ...)
  KEK_i    = HKDF-SHA256(ikm = master_i, salt = file_salt, info = b"codog-v1-or-slot-" || u8(i), len = 32)
  Slot_i   = wrap_nonce_i || ChaCha20Poly1305(KEK_i, wrap_nonce_i, FEK, aad = header[0..44] || u8(i))
  ```
- **Decryption**:
  Given 1 candidate key `K`:
  1. Compute `master = Argon2id(K, file_salt, ...)` **once**.
  2. For `i = 0 .. S-1`:
     - Derive `KEK_i = HKDF-SHA256(ikm = master, salt = file_salt, info = b"codog-v1-or-slot-" || u8(i), len = 32)`
     - Attempt `FEK = ChaCha20Poly1305(KEK_i).decrypt(wrap_nonce_i, wrapped_fek_i, aad = header[0..44] || u8(i))`
     - If decryption succeeds, break and verify `header_mac`.
  3. If no slot decrypts, fail with `WrongKeyError`.

### 3.3 AND Mode (`key_mode = 0x02`, `S = 1`, `N >= 2`)

- **Encryption & Decryption**:
  Requires exactly `N` distinct non-empty keys `K_0 .. K_{N-1}`:
  1. For each key `K_j`, compute `sub_j = Argon2id(K_j, file_salt, ...)`.
  2. Sort `[sub_0, sub_1, ..., sub_{N-1}]` in ascending unsigned lexicographical byte order.
  3. Concatenate sorted digests into `combined` (`32 * N` bytes).
  4. Derive:
     ```text
     KEK = HKDF-SHA256(ikm = combined, salt = file_salt, info = b"codog-v1-and-kek-" || u8(N), len = 32)
     ```
  5. Wrap / unwrap `FEK` in `Slot_0` with `aad = header[0..44] || 0x00`.
  6. Verify `header_mac` in constant time.

---

## 4. Payload STREAM Encryption

### 4.1 Payload Key

```text
payload_key = HKDF-SHA256(
    ikm  = FEK,
    salt = header_mac,
    info = b"codog-v1-payload-key",
    len  = 32
)
```

### 4.2 Chunk Structure

Plaintext is split into consecutive chunks `chunk_idx = 0, 1, 2, ...` of at most `chunk_size` bytes.

- For non-final chunks: `len(pt) == chunk_size`, `is_final = 0x00`, encrypted length = `chunk_size + 16`.
- For the final chunk: `0 <= len(pt) <= chunk_size`, `is_final = 0x01`, encrypted length = `len(pt) + 16`.
- An empty (0-byte) plaintext produces exactly 1 chunk with `chunk_idx = 0`, `is_final = 0x01`, `pt = b""` (16-byte ciphertext tag) when `FLAG_PADDED` is not set.

For each chunk:

```text
chunk_nonce = payload_nonce_pfx (3B) || u64_le(chunk_idx) (8B) || u8(is_final) (1B)   # 12 bytes
chunk_aad   = header_mac (32B)       || u64_le(chunk_idx) (8B) || u8(is_final) (1B)   # 41 bytes
ct_chunk    = ChaCha20Poly1305(payload_key).encrypt(chunk_nonce, pt_chunk, chunk_aad)
```

### 4.3 Optional Random Tail Padding (`FLAG_PADDED = 0x01`)

When `flags & 0x01 != 0`:
- All non-final chunks MUST remain exact `chunk_size` bytes. If `input_size > 0` and `input_size % chunk_size == chunk_size - 1`, the encryptor adjusts `chunk_size` in the header (within `[4096, 16 MiB]`) before writing so that the final partial slice always leaves at least 2 bytes for `u16_le(P)`.
- Let `tail` be the last plaintext slice (`0 <= len(tail) <= chunk_size`):
  - If `len(tail) == chunk_size`: emit `tail` as a non-final chunk (`is_final = 0`), then emit a final chunk (`is_final = 1`) with `pt = pad_bytes || u16_le(P)` (`P + 2 <= chunk_size`).
  - Otherwise (`len(tail) <= chunk_size - 2`): pick `P` within `[0, min(4096, chunk_size - len(tail) - 2)]` (preferring `P >= 128` when room permits) and emit one final chunk (`is_final = 1`) with `pt = tail || pad_bytes || u16_le(P)`.
- **Decryption** of the final chunk when `flags & 0x01 != 0`:
  - Verify `len(pt) >= 2`, read `P = u16_le(pt[-2:])`, verify `P + 2 <= len(pt)`.
  - Emit `pt[0 : len(pt) - 2 - P]`.

### 4.4 Encrypted Extension Prefix (`FLAG_HAS_EXT = 0x02`)

When `flags & 0x02 != 0`:
- The encrypted payload stream begins with a 1-to-33-byte header **inside Chunk 0's AEAD plaintext** (never in plaintext in the file header):
  ```text
  ext_prefix = u8(ext_len) || UTF8(ext)    # 0 <= ext_len <= 32, normalized lowercase without leading "."
  ```
- Only the original file extension (e.g., `"pdf"`, `"png"`, or `""` when extensionless) is encoded; the original filename stem is never stored.
- During decryption of Chunk 0 (after stripping any tail padding if Chunk 0 is also final):
  - Verify `len(pt) >= 1`, read `ext_len = pt[0]`, verify `ext_len <= 32` and `1 + ext_len <= len(pt)`.
  - Decode `UTF8(pt[1 : 1 + ext_len])`, sanitize via `normalize_extension`, and emit only `pt[1 + ext_len :]` to the output file.

### 4.5 Truncation & EOF Verification

During decryption, the reader reads ciphertext chunks of size `chunk_size + 16` with 1-byte lookahead to detect EOF:
- Every chunk before EOF is decrypted with `is_final = 0x00`.
- The chunk reaching EOF MUST decrypt with `is_final = 0x01`.
- If EOF is reached immediately after the header (0 ciphertext bytes), fail with `TruncatedFileError`.
- If decryption fails on any chunk, delete the temporary `.part` output file immediately and fail with `TamperedPayloadError`.

---

## 5. Encrypted Key File Format (`CDGK` v1)

An encrypted key file (default extension `.codogkey`, optionally extensionless) stores a single ciphertext's 32-byte `FEK` in AEAD-encrypted binary form, strictly bound to the exact target `CDG1` ciphertext via both its 32-byte `header_mac` and its 16-byte `file_salt` (which is **not** stored in the key file). Exporting and decrypting with a key file require **no extra passphrase**, and the key file stores zero original passphrase, filename, or extension metadata.

### 5.1 Binary Layout (Fixed 116 bytes)

| Offset | Size | Field | Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| 0 | 4 | `magic` | `bytes` | ASCII `"CDGK"` (`43 44 47 4B`) |
| 4 | 1 | `version` | `u8` | Must be `0x01` |
| 5 | 1 | `flags` | `u8` | Must be `0x00` |
| 6 | 2 | `reserved` | `u16 LE` | Must be `0x0000` |
| 8 | 16 | `key_salt` | `bytes` | CSPRNG random 16-byte salt |
| 24 | 12 | `wrap_nonce` | `bytes` | CSPRNG random 12-byte ChaCha20-Poly1305 nonce |
| 36 | 32 | `target_mac` | `bytes` | 32-byte `header_mac` of the bound `CDG1` encrypted file |
| 68 | 48 | `wrapped_fek` | `bytes` | `ChaCha20-Poly1305(KEK, wrap_nonce, FEK(32B), aad = bytes[0..68])` |

### 5.2 Key Derivation & Verification

```text
KEK = HKDF-SHA256(
    ikm  = target_file_salt (16B) || target_header_mac (32B),
    salt = key_salt (16B),
    info = b"codog-v1-keyfile-kek",
    len  = 32
)
```

Decryption with a key file MUST:
1. Verify exact 116-byte length, `CDGK` magic, `version == 1`, `flags == 0`, and `reserved == 0`.
2. Verify `constant_time_eq(key_file.target_mac, cdg1_header.header_mac)` (fail immediately with `KeyFileMismatchError` if mismatched).
3. Derive `KEK` using `cdg1_header.file_salt || cdg1_header.header_mac` and `key_salt`, then unwrap `FEK` with `aad = key_file_bytes[0..68]` (fail with `CorruptedHeaderError` if tag verification fails).
4. Re-verify `compute_header_mac(FEK, cdg1_header.file_salt, raw_cdg1_header_without_mac) == cdg1_header.header_mac` in constant time, then derive `payload_key` and stream-decrypt the `CDG1` payload identically to passphrase decryption.

> **Security Note**: Because `target_file_salt` is omitted from `.codogkey`, a middleman who intercepts only the key file cannot decrypt the wrapped `FEK` or recover any original passphrase/filename. However, because decryption requires no extra secret input beyond the ciphertext + key file pair, users should transmit the ciphertext and key file via separate channels.

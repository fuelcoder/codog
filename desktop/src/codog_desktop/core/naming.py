"""Filename generation, dictionary naming, key strength evaluation, and sanitization."""

from __future__ import annotations

import math
import re
import secrets
import string
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

# Unambiguous lowercase alphanumeric charset (excludes 0/o/1/l/i)
RANDOM_NAME_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
KEY_GEN_ALPHABET = (
    "23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ!@#$%^&*-_+="
)

# Windows reserved device names (case-insensitive)
_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

_INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


class NameStrategy(str, Enum):
    """Output filename generation strategy."""

    RANDOM = "random"
    DICTIONARY = "dictionary"
    MANUAL = "manual"


@dataclass(frozen=True)
class DictionaryData:
    """In-memory representation of a naming dictionary."""

    id: str
    name: str
    description: str
    separator: str
    adjectives: tuple[str, ...]
    nouns: tuple[str, ...]
    is_builtin: bool = True

    @property
    def all_words(self) -> tuple[str, ...]:
        """Combined word list for browsing or single-word selection."""
        seen: set[str] = set()
        result: list[str] = []
        for w in (*self.adjectives, *self.nouns):
            if w and w not in seen:
                seen.add(w)
                result.append(w)
        return tuple(result)


def sanitize_filename(name: str, fallback: str = "codog_file") -> str:
    """Sanitize a filename stem so it is safe on Windows, macOS, Android, and iOS."""
    cleaned = _INVALID_FILENAME_CHARS.sub("_", name.strip())
    # Strip trailing dots/spaces (forbidden on Windows) and collapse repeated underscores
    cleaned = cleaned.strip(" .")
    cleaned = re.sub(r"\s+", "_", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned)

    if not cleaned:
        cleaned = fallback

    # Guard against Windows reserved device names (e.g. CON, NUL, COM1)
    stem_upper = cleaned.split(".")[0].upper()
    if stem_upper in _WINDOWS_RESERVED_NAMES:
        cleaned = f"f_{cleaned}"

    # Enforce safe filename length across all platforms (UTF-8 <= 180 chars)
    if len(cleaned) > 120:
        cleaned = cleaned[:120].rstrip(" .")

    return cleaned or fallback


def normalize_extension(ext: str) -> str:
    """Normalize a user-provided extension to lowercase without leading dots.

    Returns "" if empty or invalid.
    """
    cleaned = ext.strip().lstrip(".")
    cleaned = _INVALID_FILENAME_CHARS.sub("", cleaned)
    cleaned = cleaned.replace(" ", "").strip(".")
    if not cleaned:
        return ""
    return cleaned


def generate_random_name(length: int = 12) -> str:
    """Generate a CSPRNG random filename stem."""
    clamped = max(6, min(length, 32))
    return "".join(secrets.choice(RANDOM_NAME_ALPHABET) for _ in range(clamped))


def generate_dictionary_name(
    dictionary: DictionaryData,
    *,
    with_digits: bool = True,
    digit_count: int = 4,
) -> str:
    """Generate a filename stem by combining words from a dictionary."""
    sep = dictionary.separator or "_"
    parts: list[str] = []

    if dictionary.adjectives and dictionary.nouns:
        parts.append(secrets.choice(dictionary.adjectives))
        parts.append(secrets.choice(dictionary.nouns))
    elif dictionary.all_words:
        word1 = secrets.choice(dictionary.all_words)
        parts.append(word1)
        if len(dictionary.all_words) > 1:
            parts.append(secrets.choice(dictionary.all_words))
    else:
        return generate_random_name(12)

    if with_digits and digit_count > 0:
        clamped_digits = max(2, min(digit_count, 8))
        digits = "".join(secrets.choice(string.digits) for _ in range(clamped_digits))
        parts.append(digits)

    return sanitize_filename(sep.join(parts))


def resolve_unique_output_path(
    output_dir: str | Path,
    stem: str,
    *,
    extension: str = "",
) -> Path:
    """Build a safe output path in output_dir, appending _1/_2 on collision."""
    directory = Path(output_dir)
    safe_stem = sanitize_filename(stem)
    norm_ext = normalize_extension(extension)
    suffix = f".{norm_ext}" if norm_ext else ""

    candidate = directory / f"{safe_stem}{suffix}"
    if not candidate.exists():
        return candidate

    counter = 1
    while True:
        candidate = directory / f"{safe_stem}_{counter}{suffix}"
        if not candidate.exists():
            return candidate
        counter += 1


def generate_random_key(length: int = 20) -> str:
    """Generate a strong CSPRNG passphrase key."""
    clamped = max(12, min(length, 64))
    return "".join(secrets.choice(KEY_GEN_ALPHABET) for _ in range(clamped))


def evaluate_key_strength(key: str) -> tuple[int, str]:
    """Return (score_0_to_4, chinese_label) for UI key strength feedback."""
    if not key:
        return (0, "未输入")

    charset_size = 0
    if any(c.islower() for c in key):
        charset_size += 26
    if any(c.isupper() for c in key):
        charset_size += 26
    if any(c.isdigit() for c in key):
        charset_size += 10
    if any(not c.isalnum() for c in key):
        charset_size += 32
    if any(ord(c) > 127 for c in key):
        charset_size += 1000  # Unicode / CJK characters

    entropy_bits = len(key) * math.log2(max(charset_size, 2))
    unique_ratio = len(set(key)) / len(key)
    effective_bits = entropy_bits * (0.5 + 0.5 * unique_ratio)

    if len(key) < 6 or effective_bits < 28:
        return (1, "弱 (易被爆破)")
    if len(key) < 10 or effective_bits < 48:
        return (2, "一般 (建议加长)")
    if effective_bits < 72:
        return (3, "强")
    return (4, "极强")

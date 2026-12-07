"""Structured exception hierarchy for codog core operations."""


class CodogError(Exception):
    """Base error for all codog operations."""


class InvalidConfigError(CodogError):
    """Raised when user inputs or cryptographic parameters are invalid."""


class InvalidFormatError(CodogError):
    """Raised when a file does not start with the codog magic header."""


class UnsupportedVersionError(CodogError):
    """Raised when the encrypted file uses an unsupported codog version."""


class CorruptedHeaderError(CodogError):
    """Raised when the binary header is malformed or exceeds safety bounds."""


class WrongKeyError(CodogError):
    """Raised when the supplied key(s) cannot unwrap the file encryption key."""


class KeyFileMismatchError(CodogError):
    """Raised when an encrypted key file does not match the target encrypted file."""


class TamperedHeaderError(CodogError):
    """Raised when the header MAC fails verification after unwrapping FEK."""


class TamperedPayloadError(CodogError):
    """Raised when a ciphertext chunk fails AEAD authentication or structure checks."""


class TruncatedFileError(CodogError):
    """Raised when an encrypted file ends prematurely."""


class CancelledError(CodogError):
    """Raised when an in-progress encrypt/decrypt task is cancelled by the user."""

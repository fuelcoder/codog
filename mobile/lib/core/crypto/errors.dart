/// Structured exception hierarchy for codog v1 core operations.
class CodogException implements Exception {
  final String message;
  const CodogException(this.message);

  @override
  String toString() => message;
}

class InvalidConfigException extends CodogException {
  const InvalidConfigException(super.message);
}

class InvalidFormatException extends CodogException {
  const InvalidFormatException(super.message);
}

class UnsupportedVersionException extends CodogException {
  const UnsupportedVersionException(super.message);
}

class CorruptedHeaderException extends CodogException {
  const CorruptedHeaderException(super.message);
}

class WrongKeyException extends CodogException {
  const WrongKeyException(super.message);
}

class KeyFileMismatchException extends CodogException {
  const KeyFileMismatchException(super.message);
}

class TamperedHeaderException extends CodogException {
  const TamperedHeaderException(super.message);
}

class TamperedPayloadException extends CodogException {
  const TamperedPayloadException(super.message);
}

class TruncatedFileException extends CodogException {
  const TruncatedFileException(super.message);
}

class CancelledException extends CodogException {
  const CancelledException(super.message);
}

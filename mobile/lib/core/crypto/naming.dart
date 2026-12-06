import 'dart:io';
import 'dart:math';

import 'package:path/path.dart' as p;

const String kRandomNameAlphabet = '23456789abcdefghjkmnpqrstuvwxyz';
const String kKeyGenAlphabet =
    '23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ!@#\$%^&*-_+=';

final Set<String> _windowsReserved = {
  'CON', 'PRN', 'AUX', 'NUL',
  for (var i = 1; i <= 9; i++) 'COM$i',
  for (var i = 1; i <= 9; i++) 'LPT$i',
};

final RegExp _invalidFilenameChars = RegExp(r'[<>:"/\\|?*\x00-\x1f]');
final Random _rng = Random.secure();

class DictionaryData {
  final String id;
  final String name;
  final String description;
  final String separator;
  final List<String> adjectives;
  final List<String> nouns;
  final bool isBuiltin;

  const DictionaryData({
    required this.id,
    required this.name,
    required this.description,
    required this.separator,
    required this.adjectives,
    required this.nouns,
    this.isBuiltin = true,
  });

  List<String> get allWords {
    final seen = <String>{};
    final result = <String>[];
    for (final w in [...adjectives, ...nouns]) {
      if (w.isNotEmpty && seen.add(w)) {
        result.add(w);
      }
    }
    return result;
  }
}

class KeyStrength {
  final int score; // 0..4
  final String label;
  const KeyStrength(this.score, this.label);
}

String sanitizeFilename(String name, {String fallback = 'codog_file'}) {
  var cleaned = name.trim().replaceAll(_invalidFilenameChars, '_');
  cleaned = cleaned.replaceAll(RegExp(r'^[ .]+|[ .]+$'), '');
  cleaned = cleaned.replaceAll(RegExp(r'\s+'), '_');
  cleaned = cleaned.replaceAll(RegExp(r'_+'), '_');

  if (cleaned.isEmpty) cleaned = fallback;

  final stemUpper = cleaned.split('.').first.toUpperCase();
  if (_windowsReserved.contains(stemUpper)) {
    cleaned = 'f_$cleaned';
  }

  if (cleaned.length > 120) {
    cleaned = cleaned.substring(0, 120).replaceAll(RegExp(r'[ .]+$'), '');
  }
  return cleaned.isEmpty ? fallback : cleaned;
}

String normalizeExtension(String ext) {
  var cleaned = ext.trim().replaceAll(RegExp(r'^\.+'), '');
  cleaned = cleaned.replaceAll(_invalidFilenameChars, '');
  cleaned = cleaned.replaceAll(' ', '').replaceAll(RegExp(r'^\.+|\.+$'), '');
  return cleaned;
}

String generateRandomName({int length = 12}) {
  final clamped = length.clamp(6, 32);
  return List.generate(
    clamped,
    (_) => kRandomNameAlphabet[_rng.nextInt(kRandomNameAlphabet.length)],
  ).join();
}

String generateRandomDigits({int count = 4}) {
  final clamped = count.clamp(2, 8);
  return List.generate(clamped, (_) => _rng.nextInt(10).toString()).join();
}

String generateDictionaryName(
  DictionaryData dictionary, {
  bool withDigits = true,
  int digitCount = 4,
}) {
  final sep = dictionary.separator.isEmpty ? '_' : dictionary.separator;
  final parts = <String>[];

  if (dictionary.adjectives.isNotEmpty && dictionary.nouns.isNotEmpty) {
    parts.add(dictionary.adjectives[_rng.nextInt(dictionary.adjectives.length)]);
    parts.add(dictionary.nouns[_rng.nextInt(dictionary.nouns.length)]);
  } else {
    final words = dictionary.allWords;
    if (words.isEmpty) return generateRandomName();
    parts.add(words[_rng.nextInt(words.length)]);
    if (words.length > 1) {
      parts.add(words[_rng.nextInt(words.length)]);
    }
  }

  if (withDigits && digitCount > 0) {
    parts.add(generateRandomDigits(count: digitCount));
  }

  return sanitizeFilename(parts.join(sep));
}

String? extractTrailingDigits(String text, String separator) {
  final escaped = RegExp.escape(separator.isEmpty ? '_' : separator);
  final match = RegExp('$escaped(\\d{2,8})\$').firstMatch(text.trim());
  return match?.group(1);
}

String applyDictionaryWord({
  required String word,
  required String currentText,
  required String separator,
  required bool withDigits,
}) {
  final sep = separator.isEmpty ? '_' : separator;
  if (!withDigits) {
    return sanitizeFilename(word);
  }
  final existing = extractTrailingDigits(currentText, sep);
  final digits = existing ?? generateRandomDigits(count: 4);
  return sanitizeFilename('$word$sep$digits');
}

String toggleTrailingDigits({
  required String currentText,
  required String separator,
  required bool withDigits,
}) {
  final sep = separator.isEmpty ? '_' : separator;
  final trimmed = currentText.trim();
  if (trimmed.isEmpty) return '';
  final existing = extractTrailingDigits(trimmed, sep);
  if (withDigits) {
    if (existing != null) return trimmed;
    return sanitizeFilename('$trimmed$sep${generateRandomDigits(count: 4)}');
  } else {
    if (existing == null) return trimmed;
    final base = trimmed.substring(0, trimmed.length - sep.length - existing.length);
    return sanitizeFilename(base);
  }
}

Future<String> resolveUniqueOutputPath(
  String outputDir,
  String stem, {
  String extension = '',
}) async {
  final safeStem = sanitizeFilename(stem);
  final normExt = normalizeExtension(extension);
  final suffix = normExt.isNotEmpty ? '.$normExt' : '';

  var candidate = p.join(outputDir, '$safeStem$suffix');
  if (!await File(candidate).exists()) return candidate;

  var counter = 1;
  while (true) {
    candidate = p.join(outputDir, '${safeStem}_$counter$suffix');
    if (!await File(candidate).exists()) return candidate;
    counter++;
  }
}

String generateRandomKey({int length = 20}) {
  final clamped = length.clamp(12, 64);
  return List.generate(
    clamped,
    (_) => kKeyGenAlphabet[_rng.nextInt(kKeyGenAlphabet.length)],
  ).join();
}

KeyStrength evaluateKeyStrength(String key) {
  if (key.isEmpty) return const KeyStrength(0, '未输入');

  var charset = 0;
  if (RegExp(r'[a-z]').hasMatch(key)) charset += 26;
  if (RegExp(r'[A-Z]').hasMatch(key)) charset += 26;
  if (RegExp(r'[0-9]').hasMatch(key)) charset += 10;
  if (RegExp(r'[^a-zA-Z0-9]').hasMatch(key)) charset += 32;
  if (key.runes.any((r) => r > 127)) charset += 1000;

  final entropy = key.length * (log(max(charset, 2)) / ln2);
  final uniqueRatio = key.runes.toSet().length / key.runes.length;
  final effective = entropy * (0.5 + 0.5 * uniqueRatio);

  if (key.length < 6 || effective < 28) return const KeyStrength(1, '弱 (易被爆破)');
  if (key.length < 10 || effective < 48) return const KeyStrength(2, '一般 (建议加长)');
  if (effective < 72) return const KeyStrength(3, '强');
  return const KeyStrength(4, '极强');
}

String formatBytes(int size) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  var val = size.toDouble();
  for (final unit in units) {
    if (val < 1024.0 || unit == units.last) {
      if (unit == 'B') return '${val.toInt()} B';
      return '${val.toStringAsFixed(2)} $unit';
    }
    val /= 1024.0;
  }
  return '$size B';
}

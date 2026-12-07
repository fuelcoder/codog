import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart' show rootBundle;
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../crypto/naming.dart';

class DictionaryRepository {
  final Directory? customDirOverride;
  final Future<String> Function(String assetPath)? assetLoader;

  const DictionaryRepository({this.customDirOverride, this.assetLoader});

  static const List<String> _builtinAssetPaths = [
    'assets/dictionaries/disguise.json',
  ];

  Future<Directory> _customDictDir() async {
    if (customDirOverride != null) {
      if (!await customDirOverride!.exists()) {
        await customDirOverride!.create(recursive: true);
      }
      return customDirOverride!;
    }
    final docs = await getApplicationDocumentsDirectory();
    final dir = Directory(p.join(docs.path, 'codog_dictionaries'));
    if (!await dir.exists()) {
      await dir.create(recursive: true);
    }
    return dir;
  }

  Future<Set<String>> _loadDeletedBuiltins(Directory? userDir) async {
    if (userDir == null) return <String>{};
    final file = File(p.join(userDir.path, '.deleted_builtins.json'));
    if (!await file.exists()) return <String>{};
    try {
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is List) {
        return decoded.map((e) => e.toString()).toSet();
      }
    } catch (_) {}
    return <String>{};
  }

  Future<void> _saveDeletedBuiltins(Directory userDir, Set<String> deleted) async {
    final file = File(p.join(userDir.path, '.deleted_builtins.json'));
    final sorted = deleted.toList()..sort();
    await file.writeAsString(const JsonEncoder.withIndent('  ').convert(sorted));
  }

  Future<List<DictionaryData>> listDictionaries() async {
    final result = <DictionaryData>[];
    final builtinIds = <String>{};
    final seen = <String>{};
    Directory? userDir;
    try {
      userDir = await _customDictDir();
    } catch (_) {}
    final deletedBuiltins = await _loadDeletedBuiltins(userDir);

    // Built-in dictionaries bundled in Flutter assets (with optional user overrides & tombstones)
    for (final assetPath in _builtinAssetPaths) {
      try {
        final raw = await (assetLoader ?? rootBundle.loadString)(assetPath);
        var parsed = _parseJson(
          raw,
          fallbackId: p.basenameWithoutExtension(assetPath),
          isBuiltin: true,
        );
        if (parsed == null) continue;
        builtinIds.add(parsed.id);
        if (deletedBuiltins.contains(parsed.id)) continue;
        if (userDir != null) {
          final overrideFile = File(p.join(userDir.path, '${parsed.id}.json'));
          if (await overrideFile.exists()) {
            final overridden = _parseJson(
              await overrideFile.readAsString(),
              fallbackId: parsed.id,
              isBuiltin: true,
            );
            if (overridden != null) parsed = overridden;
          }
        }
        if (seen.add(parsed.id)) {
          result.add(parsed);
        }
      } catch (_) {}
    }

    // Custom user dictionaries
    if (userDir != null) {
      try {
        final files = userDir
            .listSync()
            .whereType<File>()
            .where((f) {
              final name = p.basename(f.path);
              return !name.startsWith('.') && name.toLowerCase().endsWith('.json');
            })
            .toList()
          ..sort((a, b) => a.path.compareTo(b.path));
        for (final file in files) {
          final raw = await file.readAsString();
          final parsed = _parseJson(
            raw,
            fallbackId: p.basenameWithoutExtension(file.path),
            isBuiltin: false,
          );
          if (parsed != null && !builtinIds.contains(parsed.id) && seen.add(parsed.id)) {
            result.add(parsed);
          }
        }
      } catch (_) {}
    }

    return result;
  }

  Future<DictionaryData> _writeDictionary(DictionaryData dictionary) async {
    final dir = await _customDictDir();
    final payload = {
      'id': dictionary.id,
      'name': dictionary.name,
      'description': dictionary.description,
      'separator': dictionary.separator.isEmpty ? '_' : dictionary.separator,
      'adjectives': dictionary.adjectives,
      'nouns': dictionary.nouns,
    };
    final target = File(p.join(dir.path, '${dictionary.id}.json'));
    await target.writeAsString(const JsonEncoder.withIndent('  ').convert(payload));
    return dictionary;
  }

  Future<DictionaryData> addWord(String dictId, String word) async {
    final clean = word.trim();
    if (clean.isEmpty) {
      throw const FormatException('词条不能为空');
    }
    final list = await listDictionaries();
    final idx = list.indexWhere((d) => d.id == dictId);
    if (idx < 0) {
      throw FormatException('找不到词库：$dictId');
    }
    final target = list[idx];
    if (target.allWords.contains(clean)) {
      throw FormatException('词条「$clean」已存在');
    }
    final updated = DictionaryData(
      id: target.id,
      name: target.name,
      description: target.description,
      separator: target.separator,
      adjectives: target.adjectives,
      nouns: [...target.nouns, clean],
      isBuiltin: target.isBuiltin,
    );
    return _writeDictionary(updated);
  }

  Future<DictionaryData> removeWord(String dictId, String word) async {
    final list = await listDictionaries();
    final idx = list.indexWhere((d) => d.id == dictId);
    if (idx < 0) {
      throw FormatException('找不到词库：$dictId');
    }
    final target = list[idx];
    final newAdjs = target.adjectives.where((w) => w != word).toList();
    final newNouns = target.nouns.where((w) => w != word).toList();
    if (newAdjs.isEmpty && newNouns.isEmpty) {
      throw const FormatException('词库至少需要保留 1 个词条');
    }
    final updated = DictionaryData(
      id: target.id,
      name: target.name,
      description: target.description,
      separator: target.separator,
      adjectives: newAdjs,
      nouns: newNouns,
      isBuiltin: target.isBuiltin,
    );
    return _writeDictionary(updated);
  }

  Future<DictionaryData> saveCustomDictionary({
    required String name,
    required List<String> words,
    String description = '用户自定义词库',
    String separator = '_',
    String? dictId,
  }) async {
    final cleanWords = words
        .map((w) => w.trim())
        .where((w) => w.isNotEmpty)
        .toSet()
        .toList();
    if (cleanWords.isEmpty) {
      throw const FormatException('词库至少需要包含一个有效词条');
    }

    var slug = dictId ?? _slugify(name);
    if (!slug.startsWith('custom_')) {
      slug = 'custom_$slug';
    }

    final payload = {
      'id': slug,
      'name': name.trim().isEmpty ? slug : name.trim(),
      'description': description.trim(),
      'separator': separator.isEmpty ? '_' : separator,
      'adjectives': <String>[],
      'nouns': cleanWords,
    };

    final dir = await _customDictDir();
    final target = File(p.join(dir.path, '$slug.json'));
    await target.writeAsString(const JsonEncoder.withIndent('  ').convert(payload));

    return DictionaryData(
      id: slug,
      name: payload['name']! as String,
      description: payload['description']! as String,
      separator: payload['separator']! as String,
      adjectives: const [],
      nouns: cleanWords,
      isBuiltin: false,
    );
  }

  Future<DictionaryData> importDictionaryFile(String filePath, {String? name}) async {
    final file = File(filePath);
    if (!await file.exists()) {
      throw FileSystemException('词库文件不存在', filePath);
    }
    final stem = p.basenameWithoutExtension(filePath);
    final raw = await file.readAsString();

    if (filePath.toLowerCase().endsWith('.json')) {
      final decoded = jsonDecode(raw);
      if (decoded is List) {
        final words = decoded.map((e) => e.toString().trim()).where((s) => s.isNotEmpty).toList();
        return saveCustomDictionary(
          name: name ?? stem,
          words: words,
          description: '导入自 ${p.basename(filePath)}',
        );
      }
      if (decoded is Map<String, dynamic>) {
        final adjs = _stringList(decoded['adjectives']);
        final nouns = _stringList(decoded['nouns']);
        final wordsField = _stringList(decoded['words']);
        if (adjs.isNotEmpty && nouns.isNotEmpty) {
          final slug = 'custom_${_slugify(name ?? decoded['name']?.toString() ?? stem)}';
          final payload = {
            'id': slug,
            'name': (name ?? decoded['name']?.toString() ?? stem).trim(),
            'description': decoded['description']?.toString() ?? '导入自 ${p.basename(filePath)}',
            'separator': decoded['separator']?.toString() ?? '_',
            'adjectives': adjs,
            'nouns': nouns,
          };
          final dir = await _customDictDir();
          await File(p.join(dir.path, '$slug.json')).writeAsString(
            const JsonEncoder.withIndent('  ').convert(payload),
          );
          return DictionaryData(
            id: slug,
            name: payload['name']! as String,
            description: payload['description']! as String,
            separator: payload['separator']! as String,
            adjectives: adjs,
            nouns: nouns,
            isBuiltin: false,
          );
        }
        return saveCustomDictionary(
          name: name ?? decoded['name']?.toString() ?? stem,
          words: [...adjs, ...nouns, ...wordsField],
          description: decoded['description']?.toString() ?? '导入自 ${p.basename(filePath)}',
          separator: decoded['separator']?.toString() ?? '_',
        );
      }
      throw const FormatException('不支持的 JSON 词库格式');
    }

    // Plain text: one word per line or comma/tab separated
    final words = <String>[];
    for (final line in const LineSplitter().convert(raw)) {
      final trimmed = line.trim();
      if (trimmed.isEmpty || trimmed.startsWith('#')) continue;
      for (final token in trimmed.split(RegExp(r'[,，\t]+'))) {
        final t = token.trim();
        if (t.isNotEmpty) words.add(t);
      }
    }
    return saveCustomDictionary(
      name: name ?? stem,
      words: words,
      description: '导入自 ${p.basename(filePath)}',
    );
  }

  Future<bool> deleteDictionary(String dictId) async {
    final dir = await _customDictDir();
    final target = File(p.join(dir.path, '$dictId.json'));
    var removedFile = false;
    if (await target.exists()) {
      await target.delete();
      removedFile = true;
    }

    var isBuiltin = false;
    for (final assetPath in _builtinAssetPaths) {
      try {
        final raw = await (assetLoader ?? rootBundle.loadString)(assetPath);
        final parsed = _parseJson(
          raw,
          fallbackId: p.basenameWithoutExtension(assetPath),
          isBuiltin: true,
        );
        if (parsed != null && parsed.id == dictId) {
          isBuiltin = true;
          break;
        }
      } catch (_) {}
    }

    if (isBuiltin) {
      final deleted = await _loadDeletedBuiltins(dir);
      deleted.add(dictId);
      await _saveDeletedBuiltins(dir, deleted);
      return true;
    }

    return removedFile;
  }

  Future<bool> deleteCustomDictionary(String dictId) {
    return deleteDictionary(dictId);
  }

  static List<String> _stringList(Object? value) {
    if (value is! List) return const [];
    return value.map((e) => e.toString().trim()).where((s) => s.isNotEmpty).toList();
  }

  static String _slugify(String text) {
    final cleaned = text
        .trim()
        .replaceAll(RegExp(r'[^a-zA-Z0-9_\u4e00-\u9fff]+'), '_')
        .replaceAll(RegExp(r'^_+|_+$'), '')
        .toLowerCase();
    if (cleaned.isEmpty) return 'dict';
    return cleaned.length > 40 ? cleaned.substring(0, 40) : cleaned;
  }

  static DictionaryData? _parseJson(
    String raw, {
    required String fallbackId,
    required bool isBuiltin,
  }) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map<String, dynamic>) return null;
      final adjs = _stringList(decoded['adjectives']);
      var nouns = _stringList(decoded['nouns']);
      final extra = _stringList(decoded['words']);
      if (adjs.isEmpty && nouns.isEmpty && extra.isNotEmpty) {
        nouns = extra;
      }
      if (adjs.isEmpty && nouns.isEmpty) return null;
      return DictionaryData(
        id: decoded['id']?.toString() ?? fallbackId,
        name: decoded['name']?.toString() ?? fallbackId,
        description: decoded['description']?.toString() ?? '',
        separator: decoded['separator']?.toString() ?? '_',
        adjectives: adjs,
        nouns: nouns,
        isBuiltin: isBuiltin,
      );
    } catch (_) {
      return null;
    }
  }
}

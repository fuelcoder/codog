import 'dart:io';

import 'package:codog_mobile/core/crypto/naming.dart';
import 'package:codog_mobile/core/storage/dict_repository.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('sanitizeFilename and normalizeExtension match desktop behavior', () {
    expect(sanitizeFilename('bad<>:"/\\|?*name'), equals('bad_name'));
    expect(sanitizeFilename('CON'), equals('f_CON'));
    expect(sanitizeFilename('   ... '), equals('codog_file'));
    expect(normalizeExtension('.pdf'), equals('pdf'));
    expect(normalizeExtension('..PNG '), equals('PNG'));
    expect(normalizeExtension('   '), equals(''));
  });

  test('applyDictionaryWord and toggleTrailingDigits preserve user digits', () {
    expect(
      applyDictionaryWord(
        word: 'backup',
        currentText: 'final_copy_5699',
        separator: '_',
        withDigits: true,
      ),
      equals('backup_5699'),
    );

    expect(
      toggleTrailingDigits(
        currentText: 'backup_5699',
        separator: '_',
        withDigits: false,
      ),
      equals('backup'),
    );

    final reAdded = toggleTrailingDigits(
      currentText: 'backup',
      separator: '_',
      withDigits: true,
    );
    expect(RegExp(r'^backup_\d{4}$').hasMatch(reAdded), isTrue);

    expect(
      applyDictionaryWord(
        word: 'archive',
        currentText: 'backup_5699',
        separator: '_',
        withDigits: false,
      ),
      equals('archive'),
    );
  });

  test('key strength and random key generator', () {
    expect(evaluateKeyStrength('').score, equals(0));
    expect(evaluateKeyStrength('12345').score, equals(1));
    expect(evaluateKeyStrength(generateRandomKey(length: 24)).score, equals(4));
  });

  test('DictionaryRepository supports adding and removing words on built-in dictionary', () async {
    final tmp = await Directory.systemTemp.createTemp('codog_dict_test_');
    try {
      final repo = DictionaryRepository(
        customDirOverride: tmp,
        assetLoader: (assetPath) => File(assetPath).readAsString(),
      );
      final initial = await repo.listDictionaries();
      expect(initial.map((d) => d.id), contains('disguise'));

      final added = await repo.addWord('disguise', 'my_mobile_word');
      expect(added.allWords, contains('my_mobile_word'));

      final reloaded = await repo.listDictionaries();
      expect(
        reloaded.firstWhere((d) => d.id == 'disguise').allWords,
        contains('my_mobile_word'),
      );

      final removed = await repo.removeWord('disguise', 'my_mobile_word');
      expect(removed.allWords, isNot(contains('my_mobile_word')));

      final deleted = await repo.deleteDictionary('disguise');
      expect(deleted, isTrue);
      final afterDelete = await repo.listDictionaries();
      expect(afterDelete.map((d) => d.id), isNot(contains('disguise')));
    } finally {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    }
  });
}

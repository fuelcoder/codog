import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:codog_mobile/core/crypto/cipher.dart';
import 'package:codog_mobile/core/crypto/errors.dart';
import 'package:codog_mobile/core/crypto/format.dart';
import 'package:codog_mobile/core/crypto/kdf.dart';
import 'package:codog_mobile/core/crypto/keyfile.dart';
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

const int _fastM = 8 * 1024; // 8 MiB protocol minimum for fast test runs
const int _fastT = 1;
const int _fastP = 1;

Future<String> _sha256Hex(List<int> data) async {
  final digest = await Sha256().hash(data);
  return digest.bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

void main() {
  late Directory tmpDir;

  setUp(() async {
    tmpDir = await Directory.systemTemp.createTemp('codog_mobile_test_');
  });

  tearDown(() async {
    if (await tmpDir.exists()) {
      await tmpDir.delete(recursive: true);
    }
  });

  test('Python -> Flutter cross-language golden vectors decrypt identically', () async {
    final vectorsFile = File(p.join(Directory.current.path, '..', 'spec', 'test_vectors', 'vectors.json'));
    expect(await vectorsFile.exists(), isTrue, reason: 'Missing shared spec/test_vectors/vectors.json');

    final payload = jsonDecode(await vectorsFile.readAsString()) as Map<String, dynamic>;
    expect(payload['protocol'], equals('codog-v1'));

    final vectors = (payload['vectors'] as List).cast<Map<String, dynamic>>();
    expect(vectors.length, greaterThanOrEqualTo(5));

    for (final vec in vectors) {
      final name = vec['name'] as String;
      final ctPath = p.join(tmpDir.path, '$name.cdg');
      await File(ctPath).writeAsBytes(base64Decode(vec['ciphertext_b64'] as String));

      final info = await inspectFile(ctPath);
      final expectedMode = vec['key_mode'] == 'OR' ? KeyMode.or : KeyMode.and;
      expect(info.keyMode, equals(expectedMode));
      expect(info.keyCount, equals((vec['encrypt_keys'] as List).length));
      expect(info.isPadded, equals(vec['enable_padding'] as bool));
      expect(info.hasExt, equals((vec['store_extension'] as bool?) ?? false));

      final expectedPt = base64Decode(vec['plaintext_b64'] as String);
      final expectedExt = vec['expected_extension'] as String?;
      final keySets = (vec['decrypt_key_sets'] as List)
          .map((e) => (e as List).cast<String>())
          .toList();

      for (var i = 0; i < keySets.length; i++) {
        final outPath = p.join(tmpDir.path, '${name}_$i.out');
        final decRes = await decryptFile(ctPath, outPath, DecryptOptions(keys: keySets[i]));
        final actual = await File(outPath).readAsBytes();
        expect(actual, equals(expectedPt), reason: 'Plaintext mismatch on $name #$i');
        expect(decRes.recoveredExtension, equals(expectedExt));
        expect(await _sha256Hex(actual), equals(vec['plaintext_sha256']));
      }

      if (vec['key_file_b64'] != null) {
        final kfPath = p.join(tmpDir.path, '$name.codogkey');
        await File(kfPath).writeAsBytes(base64Decode(vec['key_file_b64'] as String));
        final kfInfo = await inspectKeyFile(kfPath);
        expect(constantTimeEquals(kfInfo.targetMac, info.headerMac), isTrue);

        final kfBase = p.join(tmpDir.path, '${name}_kf_auto');
        final kfRes = await decryptFile(
          ctPath,
          kfBase,
          DecryptOptions(keyFilePath: kfPath, autoRestoreExtension: true),
        );
        if (expectedExt != null && expectedExt.isNotEmpty) {
          expect(p.basename(kfRes.outputPath), equals('${name}_kf_auto.$expectedExt'));
        } else {
          expect(kfRes.outputPath, equals(kfBase));
        }
        final actualKf = await File(kfRes.outputPath).readAsBytes();
        expect(actualKf, equals(expectedPt), reason: 'Key-file plaintext mismatch on $name');
        expect(await _sha256Hex(actualKf), equals(vec['plaintext_sha256']));
      }
    }
  });

  test('Dart roundtrip covers empty, boundary, multi-chunk, and padding', () async {
    const cases = [
      (0, 4096, false),
      (0, 4096, true),
      (19, 4096, false),
      (3616, 4096, true),
      (4094, 4096, true),
      (4095, 4096, true),
      (4096, 4096, false),
      (4096, 4096, true),
      (4097, 4096, true),
      (140000, 16384, true),
    ];

    for (var idx = 0; idx < cases.length; idx++) {
      final (size, chunkSize, padded) = cases[idx];
      final src = p.join(tmpDir.path, 'secret_$idx.pdf');
      final enc = p.join(tmpDir.path, 'hidden_$idx');

      final raw = randomBytes(size);
      await File(src).writeAsBytes(raw);

      await encryptFile(
        src,
        enc,
        EncryptOptions(
          keys: const ['single-key-123'],
          keyMode: KeyMode.or,
          enablePadding: padded,
          argon2MKib: _fastM,
          argon2TCost: _fastT,
          argon2PCost: _fastP,
          chunkSize: chunkSize,
        ),
      );

      // Zero plaintext metadata check (neither filename stem nor plaintext ".pdf")
      final ctBytes = await File(enc).readAsBytes();
      expect(utf8.decode(ctBytes, allowMalformed: true).contains('secret_'), isFalse);
      expect(utf8.decode(ctBytes, allowMalformed: true).contains('.pdf'), isFalse);

      final decBase = p.join(tmpDir.path, 'restored_auto_$idx');
      final decRes = await decryptFile(
        enc,
        decBase,
        const DecryptOptions(keys: ['single-key-123'], autoRestoreExtension: true),
      );
      expect(decRes.recoveredExtension, equals('pdf'));
      expect(p.basename(decRes.outputPath), equals('restored_auto_$idx.pdf'));
      expect(await File(decRes.outputPath).readAsBytes(), equals(raw));
    }
  });

  test('OR and AND multi-key modes behave identically to spec', () async {
    final src = p.join(tmpDir.path, 'msg.txt');
    final encOr = p.join(tmpDir.path, 'enc_or');
    final encAnd = p.join(tmpDir.path, 'enc_and');
    await File(src).writeAsString('codog multi-key test payload');

    await encryptFile(
      src,
      encOr,
      const EncryptOptions(
        keys: ['k1', '密钥2', 'k3'],
        keyMode: KeyMode.or,
        argon2MKib: _fastM,
        argon2TCost: _fastT,
        argon2PCost: _fastP,
      ),
    );
    for (final k in const ['k1', '密钥2', 'k3']) {
      final out = p.join(tmpDir.path, 'or_$k.txt');
      await decryptFile(encOr, out, DecryptOptions(keys: [k]));
      expect(await File(out).readAsString(), equals('codog multi-key test payload'));
    }
    await expectLater(
      decryptFile(encOr, p.join(tmpDir.path, 'or_bad.txt'), const DecryptOptions(keys: ['wrong'])),
      throwsA(isA<WrongKeyException>()),
    );

    await encryptFile(
      src,
      encAnd,
      const EncryptOptions(
        keys: ['part-A', 'part-B', 'part-C'],
        keyMode: KeyMode.and,
        argon2MKib: _fastM,
        argon2TCost: _fastT,
        argon2PCost: _fastP,
      ),
    );
    final andOut = p.join(tmpDir.path, 'and_ok.txt');
    await decryptFile(
      encAnd,
      andOut,
      const DecryptOptions(keys: ['part-C', 'part-A', 'part-B']),
    );
    expect(await File(andOut).readAsString(), equals('codog multi-key test payload'));

    await expectLater(
      decryptFile(
        encAnd,
        p.join(tmpDir.path, 'and_wrong.txt'),
        const DecryptOptions(keys: ['part-A', 'part-B', 'bad-C']),
      ),
      throwsA(isA<WrongKeyException>()),
    );
  });

  test('Tampered header, payload, truncation, and DoS bounds are rejected', () async {
    final src = p.join(tmpDir.path, 'bin.dat');
    final enc = p.join(tmpDir.path, 'enc_bin');
    await File(src).writeAsBytes(randomBytes(12000));

    await encryptFile(
      src,
      enc,
      const EncryptOptions(
        keys: ['key1'],
        keyMode: KeyMode.or,
        argon2MKib: _fastM,
        argon2TCost: _fastT,
        argon2PCost: _fastP,
        chunkSize: 4096,
      ),
    );
    final info = await inspectFile(enc);
    final orig = await File(enc).readAsBytes();

    // Flip 1 bit in header MAC
    final badMac = Uint8List.fromList(orig);
    badMac[info.headerSize - 1] ^= 0x01;
    final badMacPath = p.join(tmpDir.path, 'bad_mac');
    await File(badMacPath).writeAsBytes(badMac);
    await expectLater(
      decryptFile(badMacPath, p.join(tmpDir.path, 'o1'), const DecryptOptions(keys: ['key1'])),
      throwsA(isA<TamperedHeaderException>()),
    );

    // Flip 1 bit in ciphertext body
    final badBody = Uint8List.fromList(orig);
    badBody[info.headerSize + 8] ^= 0x80;
    final badBodyPath = p.join(tmpDir.path, 'bad_body');
    await File(badBodyPath).writeAsBytes(badBody);
    await expectLater(
      decryptFile(badBodyPath, p.join(tmpDir.path, 'o2'), const DecryptOptions(keys: ['key1'])),
      throwsA(isA<TamperedPayloadException>()),
    );

    // Truncate final chunk
    final truncPath = p.join(tmpDir.path, 'trunc');
    await File(truncPath).writeAsBytes(orig.sublist(0, info.headerSize + 4096 + 16));
    await expectLater(
      decryptFile(truncPath, p.join(tmpDir.path, 'o3'), const DecryptOptions(keys: ['key1'])),
      throwsA(isA<TamperedPayloadException>()),
    );

    // Malicious huge Argon2 memory header (2 GiB)
    final dosPath = p.join(tmpDir.path, 'dos_hdr');
    await File(dosPath).writeAsBytes(
      encodeHeaderPrefix(
        version: 1,
        keyMode: KeyMode.or,
        keyCount: 1,
        flags: 0,
        argon2MKib: 2 * 1024 * 1024,
        argon2TCost: 1,
        argon2PCost: 1,
        chunkSize: 4096,
        fileSalt: Uint8List(16),
        payloadNoncePfx: Uint8List(3),
        slotCount: 1,
      ),
    );
    await expectLater(inspectFile(dosPath), throwsA(isA<CorruptedHeaderException>()));
  });

  test('CDGK key file export, decrypt roundtrip, and security rejections', () async {
    final src1 = p.join(tmpDir.path, 'contract.pdf');
    final enc1 = p.join(tmpDir.path, 'cipher_one');
    final enc2 = p.join(tmpDir.path, 'cipher_two');
    final kf1 = p.join(tmpDir.path, 'cipher_one.codogkey');
    final kfNoExt = p.join(tmpDir.path, 'cipher_one_key');
    final raw1 = randomBytes(20000);
    await File(src1).writeAsBytes(raw1);

    final encRes1 = await encryptFile(
      src1,
      enc1,
      const EncryptOptions(
        keys: ['part-1', 'part-2'],
        keyMode: KeyMode.and,
        enablePadding: true,
        argon2MKib: _fastM,
        argon2TCost: _fastT,
        argon2PCost: _fastP,
        chunkSize: 4096,
        retainFek: true,
      ),
    );
    expect(encRes1.retainedFek, isNotNull);
    expect(encRes1.headerMac, isNotNull);
    expect(encRes1.fileSalt, isNotNull);
    final headerMac1 = encRes1.headerMac!;
    final fileSalt1 = encRes1.fileSalt!;
    expect(headerMac1.length, equals(32));
    expect(fileSalt1.length, equals(16));

    await encryptFile(
      src1,
      enc2,
      const EncryptOptions(
        keys: ['other-key'],
        keyMode: KeyMode.or,
        argon2MKib: _fastM,
        argon2TCost: _fastT,
        argon2PCost: _fastP,
      ),
    );

    final fekCopy = Uint8List.fromList(encRes1.retainedFek!);
    await exportKeyFile(
      outputPath: kf1,
      fek: fekCopy,
      targetHeaderMac: headerMac1,
      targetFileSalt: fileSalt1,
    );
    await exportKeyFile(
      outputPath: kfNoExt,
      fek: fekCopy,
      targetHeaderMac: headerMac1,
      targetFileSalt: fileSalt1,
    );
    wipeBytes(encRes1.retainedFek!);
    wipeBytes(fekCopy);

    final kfBytes = await File(kf1).readAsBytes();
    expect(kfBytes.length, equals(kKeyFileTotalSize));
    expect(utf8.decode(kfBytes, allowMalformed: true).contains('contract'), isFalse);
    expect(utf8.decode(kfBytes, allowMalformed: true).contains('part-1'), isFalse);

    final kfInfo = await inspectKeyFile(kf1);
    final ctInfo1 = await inspectFile(enc1);
    expect(constantTimeEquals(kfInfo.targetMac, ctInfo1.headerMac), isTrue);

    // Decrypt using .codogkey and extensionless key file (no passphrase needed)
    final out1 = p.join(tmpDir.path, 'out1.pdf');
    await decryptFile(enc1, out1, DecryptOptions(keyFilePath: kf1));
    expect(await File(out1).readAsBytes(), equals(raw1));

    final out2 = p.join(tmpDir.path, 'out2.pdf');
    await decryptFile(enc1, out2, DecryptOptions(keyFilePath: kfNoExt));
    expect(await File(out2).readAsBytes(), equals(raw1));

    // Mismatched ciphertext -> KeyFileMismatchException
    await expectLater(
      decryptFile(enc2, p.join(tmpDir.path, 'mismatch.pdf'), DecryptOptions(keyFilePath: kf1)),
      throwsA(isA<KeyFileMismatchException>()),
    );

    // Tampered keyfile -> CorruptedHeaderException (AEAD tag mismatch)
    final tamperedKf = Uint8List.fromList(kfBytes);
    tamperedKf[tamperedKf.length - 1] ^= 0x01;
    final tamperedKfPath = p.join(tmpDir.path, 'tampered.codogkey');
    await File(tamperedKfPath).writeAsBytes(tamperedKf);
    await expectLater(
      decryptFile(
        enc1,
        p.join(tmpDir.path, 'tampered.pdf'),
        DecryptOptions(keyFilePath: tamperedKfPath),
      ),
      throwsA(isA<CorruptedHeaderException>()),
    );

    // Invalid magic -> InvalidFormatException
    final badMagicPath = p.join(tmpDir.path, 'bad_magic.codogkey');
    await File(badMagicPath).writeAsBytes(Uint8List(kKeyFileTotalSize));
    await expectLater(inspectKeyFile(badMagicPath), throwsA(isA<InvalidFormatException>()));

    // Unsupported version -> UnsupportedVersionException
    final badVer = Uint8List.fromList(kfBytes);
    badVer[4] = 99;
    final badVerPath = p.join(tmpDir.path, 'bad_ver.codogkey');
    await File(badVerPath).writeAsBytes(badVer);
    await expectLater(inspectKeyFile(badVerPath), throwsA(isA<UnsupportedVersionException>()));
  });
}

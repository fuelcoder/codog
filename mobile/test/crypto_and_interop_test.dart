import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:codog_mobile/core/crypto/cipher.dart';
import 'package:codog_mobile/core/crypto/errors.dart';
import 'package:codog_mobile/core/crypto/format.dart';
import 'package:codog_mobile/core/crypto/kdf.dart';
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

      final expectedPt = base64Decode(vec['plaintext_b64'] as String);
      final keySets = (vec['decrypt_key_sets'] as List)
          .map((e) => (e as List).cast<String>())
          .toList();

      for (var i = 0; i < keySets.length; i++) {
        final outPath = p.join(tmpDir.path, '${name}_$i.out');
        await decryptFile(ctPath, outPath, DecryptOptions(keys: keySets[i]));
        final actual = await File(outPath).readAsBytes();
        expect(actual, equals(expectedPt), reason: 'Plaintext mismatch on $name #$i');
        expect(await _sha256Hex(actual), equals(vec['plaintext_sha256']));
      }
    }
  });

  test('Dart roundtrip covers empty, boundary, multi-chunk, and padding', () async {
    const cases = [
      (0, 4096, false),
      (0, 4096, true),
      (19, 4096, false),
      (4096, 4096, false),
      (4096, 4096, true),
      (4097, 4096, true),
      (140000, 16384, true),
    ];

    for (var idx = 0; idx < cases.length; idx++) {
      final (size, chunkSize, padded) = cases[idx];
      final src = p.join(tmpDir.path, 'secret_$idx.pdf');
      final enc = p.join(tmpDir.path, 'hidden_$idx');
      final dec = p.join(tmpDir.path, 'restored_$idx.pdf');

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

      // Zero original metadata check
      final ctBytes = await File(enc).readAsBytes();
      expect(utf8.decode(ctBytes, allowMalformed: true).contains('secret_'), isFalse);

      await decryptFile(enc, dec, const DecryptOptions(keys: ['single-key-123']));
      expect(await File(dec).readAsBytes(), equals(raw));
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
}

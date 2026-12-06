import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'errors.dart';
import 'format.dart';

const int kFekLen = 32;
const int kKeyLen = 32;
const int kTagLen = 16;

final Random _csprng = Random.secure();

Uint8List randomBytes(int length) {
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    out[i] = _csprng.nextInt(256);
  }
  return out;
}

void wipeBytes(Uint8List? buf) {
  if (buf == null) return;
  buf.fillRange(0, buf.length, 0);
}

bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

int compareUnsignedBytes(Uint8List a, Uint8List b) {
  final minLen = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < minLen; i++) {
    if (a[i] != b[i]) return a[i].compareTo(b[i]);
  }
  return a.length.compareTo(b.length);
}

List<Uint8List> validateKeysForEncrypt(List<String> keys, KeyMode keyMode) {
  if (keys.isEmpty) {
    throw const InvalidConfigException('请至少输入一个密钥');
  }
  final encoded = <Uint8List>[];
  final seen = <String>{};
  for (var i = 0; i < keys.length; i++) {
    final k = keys[i];
    if (k.isEmpty) {
      throw InvalidConfigException('第 ${i + 1} 个密钥不能为空');
    }
    if (!seen.add(k)) {
      throw const InvalidConfigException('不允许输入完全相同的重复密钥');
    }
    encoded.add(Uint8List.fromList(utf8.encode(k)));
  }

  final minKeys = keyMode == KeyMode.and ? kMinKeysAnd : kMinKeysOr;
  if (encoded.length < minKeys || encoded.length > kMaxKeys) {
    final modeName = keyMode == KeyMode.and ? 'AND' : 'OR';
    throw InvalidConfigException('$modeName 模式需要 $minKeys..$kMaxKeys 把不重复的密钥');
  }
  return encoded;
}

List<Uint8List> validateKeysForDecrypt(List<String> keys, CodogHeader header) {
  if (keys.isEmpty) {
    throw const InvalidConfigException('请输入解密密钥');
  }
  final encoded = <Uint8List>[];
  for (var i = 0; i < keys.length; i++) {
    final k = keys[i];
    if (k.isEmpty) {
      throw InvalidConfigException('第 ${i + 1} 个密钥不能为空');
    }
    encoded.add(Uint8List.fromList(utf8.encode(k)));
  }

  if (header.keyMode == KeyMode.or) {
    if (encoded.length != 1) {
      throw const InvalidConfigException('OR 模式只需输入 1 把密钥');
    }
  } else {
    if (encoded.length != header.keyCount) {
      throw InvalidConfigException(
        'AND 模式需要输入全部 ${header.keyCount} 把密钥，当前仅提供了 ${encoded.length} 把',
      );
    }
    if (keys.toSet().length != keys.length) {
      throw const InvalidConfigException('AND 模式需要输入彼此不同的全部密钥');
    }
  }
  return encoded;
}

Future<Uint8List> deriveArgon2id(
  Uint8List passwordBytes,
  Uint8List salt, {
  required int memoryKib,
  required int iterations,
  required int parallelism,
}) async {
  final argon2 = Argon2id(
    parallelism: parallelism,
    memory: memoryKib,
    iterations: iterations,
    hashLength: kKeyLen,
  );
  final key = await argon2.deriveKey(
    secretKey: SecretKey(passwordBytes),
    nonce: salt,
  );
  return Uint8List.fromList(await key.extractBytes());
}

Future<Uint8List> hkdfSha256(
  Uint8List ikm,
  Uint8List salt,
  List<int> info, {
  int length = kKeyLen,
}) async {
  final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: length);
  final derived = await hkdf.deriveKey(
    secretKey: SecretKey(ikm),
    nonce: salt,
    info: info,
  );
  return Uint8List.fromList(await derived.extractBytes());
}

Future<Uint8List> computeHeaderMac(
  Uint8List fek,
  Uint8List fileSalt,
  Uint8List rawHeaderWithoutMac,
) async {
  final macKey = await hkdfSha256(
    fek,
    fileSalt,
    utf8.encode('codog-v1-header-mac'),
    length: kHeaderMacLen,
  );
  try {
    final hmac = Hmac.sha256();
    final mac = await hmac.calculateMac(
      rawHeaderWithoutMac,
      secretKey: SecretKey(macKey),
    );
    return Uint8List.fromList(mac.bytes);
  } finally {
    wipeBytes(macKey);
  }
}

Future<Uint8List> derivePayloadKey(Uint8List fek, Uint8List headerMac) {
  return hkdfSha256(
    fek,
    headerMac,
    utf8.encode('codog-v1-payload-key'),
    length: kKeyLen,
  );
}

Future<Uint8List> aeadEncryptCombined({
  required Chacha20 aead,
  required SecretKey key,
  required Uint8List nonce,
  required Uint8List plaintext,
  required Uint8List aad,
}) async {
  final box = await aead.encrypt(
    plaintext,
    secretKey: key,
    nonce: nonce,
    aad: aad,
  );
  final combined = Uint8List(box.cipherText.length + kTagLen);
  combined.setRange(0, box.cipherText.length, box.cipherText);
  combined.setRange(box.cipherText.length, combined.length, box.mac.bytes);
  return combined;
}

class _AuthFailure implements Exception {
  const _AuthFailure();
}

Future<Uint8List> aeadDecryptCombined({
  required Chacha20 aead,
  required SecretKey key,
  required Uint8List nonce,
  required Uint8List ciphertextWithTag,
  required Uint8List aad,
}) async {
  if (ciphertextWithTag.length < kTagLen) {
    throw const _AuthFailure();
  }
  final split = ciphertextWithTag.length - kTagLen;
  final ct = Uint8List.sublistView(ciphertextWithTag, 0, split);
  final tag = Uint8List.sublistView(ciphertextWithTag, split);
  final box = SecretBox(ct, nonce: nonce, mac: Mac(tag));
  try {
    final plain = await aead.decrypt(box, secretKey: key, aad: aad);
    return Uint8List.fromList(plain);
  } on SecretBoxAuthenticationError {
    throw const _AuthFailure();
  }
}

Uint8List _concatByte(Uint8List prefix, int byteVal) {
  final out = Uint8List(prefix.length + 1);
  out.setRange(0, prefix.length, prefix);
  out[prefix.length] = byteVal & 0xFF;
  return out;
}

Future<List<KeySlot>> wrapFekSlots({
  required Uint8List fek,
  required List<Uint8List> encodedKeys,
  required KeyMode keyMode,
  required Uint8List headerPrefix,
  required Uint8List fileSalt,
  required int argon2MKib,
  required int argon2TCost,
  required int argon2PCost,
}) async {
  final aead = Chacha20.poly1305Aead();

  if (keyMode == KeyMode.or) {
    final slots = <KeySlot>[];
    final infoPrefix = Uint8List.fromList(utf8.encode('codog-v1-or-slot-'));
    for (var i = 0; i < encodedKeys.length; i++) {
      final master = await deriveArgon2id(
        encodedKeys[i],
        fileSalt,
        memoryKib: argon2MKib,
        iterations: argon2TCost,
        parallelism: argon2PCost,
      );
      Uint8List? kek;
      try {
        kek = await hkdfSha256(master, fileSalt, _concatByte(infoPrefix, i));
        final wrapNonce = randomBytes(kWrapNonceLen);
        final aad = _concatByte(headerPrefix, i);
        final wrappedFek = await aeadEncryptCombined(
          aead: aead,
          key: SecretKey(kek),
          nonce: wrapNonce,
          plaintext: fek,
          aad: aad,
        );
        slots.add(KeySlot(wrapNonce: wrapNonce, wrappedFek: wrappedFek));
      } finally {
        wipeBytes(master);
        wipeBytes(kek);
      }
    }
    return slots;
  }

  // AND mode: order-independent sorted Argon2id subkey combination
  final subkeys = <Uint8List>[];
  Uint8List? combined;
  Uint8List? kek;
  try {
    for (final keyBytes in encodedKeys) {
      subkeys.add(
        await deriveArgon2id(
          keyBytes,
          fileSalt,
          memoryKib: argon2MKib,
          iterations: argon2TCost,
          parallelism: argon2PCost,
        ),
      );
    }
    subkeys.sort(compareUnsignedBytes);
    combined = Uint8List(subkeys.length * kKeyLen);
    for (var i = 0; i < subkeys.length; i++) {
      combined.setRange(i * kKeyLen, (i + 1) * kKeyLen, subkeys[i]);
    }
    final infoPrefix = Uint8List.fromList(utf8.encode('codog-v1-and-kek-'));
    kek = await hkdfSha256(
      combined,
      fileSalt,
      _concatByte(infoPrefix, encodedKeys.length),
    );
    final wrapNonce = randomBytes(kWrapNonceLen);
    final aad = _concatByte(headerPrefix, 0);
    final wrappedFek = await aeadEncryptCombined(
      aead: aead,
      key: SecretKey(kek),
      nonce: wrapNonce,
      plaintext: fek,
      aad: aad,
    );
    return [KeySlot(wrapNonce: wrapNonce, wrappedFek: wrappedFek)];
  } finally {
    for (final sk in subkeys) {
      wipeBytes(sk);
    }
    wipeBytes(combined);
    wipeBytes(kek);
  }
}

Future<Uint8List> unwrapFek({
  required CodogHeader header,
  required Uint8List rawHeaderWithoutMac,
  required List<Uint8List> encodedKeys,
}) async {
  final aead = Chacha20.poly1305Aead();
  final headerPrefix = Uint8List.sublistView(rawHeaderWithoutMac, 0, kPrefixSize);
  Uint8List? fek;

  if (header.keyMode == KeyMode.or) {
    final master = await deriveArgon2id(
      encodedKeys[0],
      header.fileSalt,
      memoryKib: header.argon2MKib,
      iterations: header.argon2TCost,
      parallelism: header.argon2PCost,
    );
    final infoPrefix = Uint8List.fromList(utf8.encode('codog-v1-or-slot-'));
    try {
      for (var i = 0; i < header.slots.length; i++) {
        final slot = header.slots[i];
        final kek = await hkdfSha256(master, header.fileSalt, _concatByte(infoPrefix, i));
        try {
          final aad = _concatByte(headerPrefix, i);
          fek = await aeadDecryptCombined(
            aead: aead,
            key: SecretKey(kek),
            nonce: slot.wrapNonce,
            ciphertextWithTag: slot.wrappedFek,
            aad: aad,
          );
          break;
        } on _AuthFailure {
          continue;
        } finally {
          wipeBytes(kek);
        }
      }
    } finally {
      wipeBytes(master);
    }

    if (fek == null) {
      throw const WrongKeyException('解密密钥不正确');
    }
  } else {
    final subkeys = <Uint8List>[];
    Uint8List? combined;
    Uint8List? kek;
    try {
      for (final keyBytes in encodedKeys) {
        subkeys.add(
          await deriveArgon2id(
            keyBytes,
            header.fileSalt,
            memoryKib: header.argon2MKib,
            iterations: header.argon2TCost,
            parallelism: header.argon2PCost,
          ),
        );
      }
      subkeys.sort(compareUnsignedBytes);
      combined = Uint8List(subkeys.length * kKeyLen);
      for (var i = 0; i < subkeys.length; i++) {
        combined.setRange(i * kKeyLen, (i + 1) * kKeyLen, subkeys[i]);
      }
      final infoPrefix = Uint8List.fromList(utf8.encode('codog-v1-and-kek-'));
      kek = await hkdfSha256(
        combined,
        header.fileSalt,
        _concatByte(infoPrefix, header.keyCount),
      );
      final slot = header.slots[0];
      final aad = _concatByte(headerPrefix, 0);
      try {
        fek = await aeadDecryptCombined(
          aead: aead,
          key: SecretKey(kek),
          nonce: slot.wrapNonce,
          ciphertextWithTag: slot.wrappedFek,
          aad: aad,
        );
      } on _AuthFailure {
        throw const WrongKeyException('密钥组合不正确（请核对全部密钥）');
      }
    } finally {
      for (final sk in subkeys) {
        wipeBytes(sk);
      }
      wipeBytes(combined);
      wipeBytes(kek);
    }
  }

  if (fek.length != kFekLen) {
    wipeBytes(fek);
    throw const TamperedHeaderException('解封的 FEK 长度非法');
  }

  final expectedMac = await computeHeaderMac(fek, header.fileSalt, rawHeaderWithoutMac);
  if (!constantTimeEquals(expectedMac, header.headerMac)) {
    wipeBytes(fek);
    throw const TamperedHeaderException('文件头完整性校验失败（文件可能已被篡改）');
  }

  return fek;
}

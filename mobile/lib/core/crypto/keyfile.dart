import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:path/path.dart' as p;

import 'errors.dart';
import 'format.dart';
import 'kdf.dart';

/// ASCII "CDGK" (0x43, 0x44, 0x47, 0x4B)
const List<int> kKeyFileMagic = [0x43, 0x44, 0x47, 0x4B];
const int kKeyFileVersion = 1;
const int kKeyFileHeaderSize = 68;
const int kKeyFileTotalSize = kKeyFileHeaderSize + kWrappedFekLen; // 116 bytes

class KeyFileData {
  final int version;
  final Uint8List keySalt;
  final Uint8List wrapNonce;
  final Uint8List targetMac;
  final Uint8List wrappedFek;
  final Uint8List rawHeader;

  const KeyFileData({
    required this.version,
    required this.keySalt,
    required this.wrapNonce,
    required this.targetMac,
    required this.wrappedFek,
    required this.rawHeader,
  });
}

class KeyFileInspectInfo {
  final int version;
  final Uint8List targetMac;

  const KeyFileInspectInfo({
    required this.version,
    required this.targetMac,
  });
}

Future<Uint8List> _deriveKeyFileKek(
  Uint8List targetFileSalt,
  Uint8List targetHeaderMac,
  Uint8List keySalt,
) {
  final ikm = Uint8List(targetFileSalt.length + targetHeaderMac.length)
    ..setRange(0, targetFileSalt.length, targetFileSalt)
    ..setRange(targetFileSalt.length, targetFileSalt.length + targetHeaderMac.length, targetHeaderMac);
  return hkdfSha256(ikm, keySalt, utf8.encode('codog-v1-keyfile-kek'));
}

Future<String> exportKeyFile({
  required String outputPath,
  required Uint8List fek,
  required Uint8List targetHeaderMac,
  required Uint8List targetFileSalt,
}) async {
  if (fek.length != kFekLen) {
    throw const InvalidConfigException('Invalid FEK length');
  }
  if (targetHeaderMac.length != kHeaderMacLen) {
    throw const InvalidConfigException('Invalid target header MAC length');
  }
  if (targetFileSalt.length != kSaltLen) {
    throw const InvalidConfigException('Invalid target file salt length');
  }

  final dst = File(outputPath);
  await dst.parent.create(recursive: true);

  final keySalt = randomBytes(kSaltLen);
  final wrapNonce = randomBytes(kWrapNonceLen);

  final rawHeader = Uint8List(kKeyFileHeaderSize);
  final bd = ByteData.sublistView(rawHeader);
  rawHeader.setRange(0, 4, kKeyFileMagic);
  bd.setUint8(4, kKeyFileVersion);
  bd.setUint8(5, 0);
  bd.setUint16(6, 0, Endian.little);
  rawHeader.setRange(8, 24, keySalt);
  rawHeader.setRange(24, 36, wrapNonce);
  rawHeader.setRange(36, 68, targetHeaderMac);

  Uint8List? kek;
  String? tmpPath;
  try {
    kek = await _deriveKeyFileKek(targetFileSalt, targetHeaderMac, keySalt);
    final wrappedFek = await aeadEncryptCombined(
      aead: Chacha20.poly1305Aead(),
      key: SecretKey(kek),
      nonce: wrapNonce,
      plaintext: fek,
      aad: rawHeader,
    );

    final hex = randomBytes(8).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    tmpPath = p.join(p.dirname(outputPath), '.codog_tmp_$hex.part');
    final outBytes = Uint8List(kKeyFileTotalSize);
    outBytes.setRange(0, kKeyFileHeaderSize, rawHeader);
    outBytes.setRange(kKeyFileHeaderSize, kKeyFileTotalSize, wrappedFek);
    await File(tmpPath).writeAsBytes(outBytes, flush: true);

    if (await dst.exists()) {
      await dst.delete();
    }
    await File(tmpPath).rename(dst.path);
    tmpPath = null;
    return dst.path;
  } catch (_) {
    if (tmpPath != null) {
      try {
        final f = File(tmpPath);
        if (await f.exists()) await f.delete();
      } catch (_) {}
    }
    rethrow;
  } finally {
    wipeBytes(kek);
  }
}

Future<KeyFileData> readKeyFile(String filePath) async {
  final file = File(filePath);
  if (!await file.exists()) {
    throw FileSystemException('密钥文件不存在', filePath);
  }
  final size = await file.length();
  if (size < 4) {
    throw const InvalidFormatException('不是有效的 codog 密钥文件（缺少 CDGK 魔数头）');
  }
  if (size != kKeyFileTotalSize) {
    final raf = await file.open(mode: FileMode.read);
    final head = await readExactOrEof(raf, 4);
    await raf.close();
    if (head.length < 4 ||
        head[0] != kKeyFileMagic[0] ||
        head[1] != kKeyFileMagic[1] ||
        head[2] != kKeyFileMagic[2] ||
        head[3] != kKeyFileMagic[3]) {
      throw const InvalidFormatException('不是有效的 codog 密钥文件（缺少 CDGK 魔数头）');
    }
    throw CorruptedHeaderException(
      '密钥文件长度异常（应为 $kKeyFileTotalSize 字节，实际 $size 字节）',
    );
  }

  final raw = await file.readAsBytes();
  if (raw[0] != kKeyFileMagic[0] ||
      raw[1] != kKeyFileMagic[1] ||
      raw[2] != kKeyFileMagic[2] ||
      raw[3] != kKeyFileMagic[3]) {
    throw const InvalidFormatException('不是有效的 codog 密钥文件（缺少 CDGK 魔数头）');
  }

  final rawHeader = Uint8List.fromList(raw.sublist(0, kKeyFileHeaderSize));
  final wrappedFek = Uint8List.fromList(raw.sublist(kKeyFileHeaderSize));
  final bd = ByteData.sublistView(rawHeader);

  final version = bd.getUint8(4);
  if (version != kKeyFileVersion) {
    throw UnsupportedVersionException('不支持的密钥文件版本: $version');
  }
  final flags = bd.getUint8(5);
  final reserved = bd.getUint16(6, Endian.little);
  if (flags != 0 || reserved != 0) {
    throw const CorruptedHeaderException('密钥文件保留标志位异常');
  }

  return KeyFileData(
    version: version,
    keySalt: Uint8List.fromList(rawHeader.sublist(8, 24)),
    wrapNonce: Uint8List.fromList(rawHeader.sublist(24, 36)),
    targetMac: Uint8List.fromList(rawHeader.sublist(36, 68)),
    wrappedFek: wrappedFek,
    rawHeader: rawHeader,
  );
}

Future<KeyFileInspectInfo> inspectKeyFile(String filePath) async {
  final data = await readKeyFile(filePath);
  return KeyFileInspectInfo(
    version: data.version,
    targetMac: data.targetMac,
  );
}

Future<Uint8List> unwrapFekFromKeyFile({
  required String keyFilePath,
  required Uint8List expectedTargetMac,
  required Uint8List targetFileSalt,
}) async {
  final kf = await readKeyFile(keyFilePath);
  if (!constantTimeEquals(kf.targetMac, expectedTargetMac)) {
    throw const KeyFileMismatchException('该密钥文件与当前选中的密文文件不匹配');
  }

  Uint8List? kek;
  try {
    kek = await _deriveKeyFileKek(targetFileSalt, expectedTargetMac, kf.keySalt);
    try {
      return await aeadDecryptCombined(
        aead: Chacha20.poly1305Aead(),
        key: SecretKey(kek),
        nonce: kf.wrapNonce,
        ciphertextWithTag: kf.wrappedFek,
        aad: kf.rawHeader,
      );
    } catch (_) {
      throw const CorruptedHeaderException('密钥文件校验失败（文件可能已损坏或被篡改）');
    }
  } finally {
    wipeBytes(kek);
  }
}

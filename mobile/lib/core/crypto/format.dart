import 'dart:io';
import 'dart:typed_data';

import 'errors.dart';

/// ASCII "CDG1" (0x43, 0x44, 0x47, 0x31)
const List<int> kCodogMagic = [0x43, 0x44, 0x47, 0x31];
const int kCodogVersion = 1;

const int kFlagNone = 0x00;
const int kFlagPadded = 0x01;
const int kFlagHasExt = 0x02;
const int kAllowedFlagsMask = kFlagPadded | kFlagHasExt;

const int kMinKeysOr = 1;
const int kMinKeysAnd = 2;
const int kMaxKeys = 32;

const int kMinArgon2MKib = 8 * 1024;
const int kMaxArgon2MKib = 512 * 1024;
const int kMinArgon2TCost = 1;
const int kMaxArgon2TCost = 16;
const int kMinArgon2PCost = 1;
const int kMaxArgon2PCost = 16;

const int kDefaultArgon2MKib = 32 * 1024;
const int kDefaultArgon2TCost = 3;
const int kDefaultArgon2PCost = 2;

const int kMinChunkSize = 4 * 1024;
const int kMaxChunkSize = 4 * 1024 * 1024;
const int kDefaultChunkSize = 64 * 1024;

const int kSaltLen = 16;
const int kPayloadNoncePrefixLen = 3;
const int kWrapNonceLen = 12;
const int kWrappedFekLen = 48; // 32B FEK + 16B Poly1305 tag
const int kSlotSize = kWrapNonceLen + kWrappedFekLen; // 60 bytes
const int kHeaderMacLen = 32;
const int kPrefixSize = 44;

enum KeyMode {
  or(1),
  and(2);

  final int code;
  const KeyMode(this.code);

  static KeyMode fromCode(int code) {
    for (final mode in KeyMode.values) {
      if (mode.code == code) return mode;
    }
    throw CorruptedHeaderException('Unknown key mode: $code');
  }
}

enum SecurityLevel {
  standard(32 * 1024, 3, 2, '标准 (32 MiB · 手机与电脑均流畅)'),
  high(64 * 1024, 3, 4, '高强 (64 MiB · 推荐重要文件)'),
  extreme(128 * 1024, 4, 4, '极致 (128 MiB · 极高抗爆破)');

  final int memoryKib;
  final int iterations;
  final int parallelism;
  final String label;

  const SecurityLevel(
    this.memoryKib,
    this.iterations,
    this.parallelism,
    this.label,
  );
}

class KeySlot {
  final Uint8List wrapNonce; // 12 bytes
  final Uint8List wrappedFek; // 48 bytes

  const KeySlot({required this.wrapNonce, required this.wrappedFek});

  Uint8List encode() {
    if (wrapNonce.length != kWrapNonceLen || wrappedFek.length != kWrappedFekLen) {
      throw const CorruptedHeaderException('Invalid key slot field length');
    }
    final out = Uint8List(kSlotSize);
    out.setRange(0, kWrapNonceLen, wrapNonce);
    out.setRange(kWrapNonceLen, kSlotSize, wrappedFek);
    return out;
  }

  factory KeySlot.decode(Uint8List data) {
    if (data.length != kSlotSize) {
      throw const CorruptedHeaderException('Truncated key slot');
    }
    return KeySlot(
      wrapNonce: Uint8List.fromList(data.sublist(0, kWrapNonceLen)),
      wrappedFek: Uint8List.fromList(data.sublist(kWrapNonceLen, kSlotSize)),
    );
  }
}

class CodogHeader {
  final int version;
  final KeyMode keyMode;
  final int keyCount;
  final int flags;
  final int argon2MKib;
  final int argon2TCost;
  final int argon2PCost;
  final int chunkSize;
  final Uint8List fileSalt;
  final Uint8List payloadNoncePfx;
  final List<KeySlot> slots;
  final Uint8List headerMac;

  const CodogHeader({
    required this.version,
    required this.keyMode,
    required this.keyCount,
    required this.flags,
    required this.argon2MKib,
    required this.argon2TCost,
    required this.argon2PCost,
    required this.chunkSize,
    required this.fileSalt,
    required this.payloadNoncePfx,
    required this.slots,
    required this.headerMac,
  });

  int get slotCount => slots.length;
  bool get isPadded => (flags & kFlagPadded) != 0;
  bool get hasExt => (flags & kFlagHasExt) != 0;
  int get totalSize => kPrefixSize + kSlotSize * slotCount + kHeaderMacLen;
}

class FileInspectInfo {
  final int version;
  final KeyMode keyMode;
  final int keyCount;
  final int requiredInputKeys;
  final bool isPadded;
  final int argon2MKib;
  final int argon2TCost;
  final int argon2PCost;
  final int chunkSize;
  final int headerSize;
  final int fileSize;
  final Uint8List headerMac;
  final bool hasExt;

  const FileInspectInfo({
    required this.version,
    required this.keyMode,
    required this.keyCount,
    required this.requiredInputKeys,
    required this.isPadded,
    required this.argon2MKib,
    required this.argon2TCost,
    required this.argon2PCost,
    required this.chunkSize,
    required this.headerSize,
    required this.fileSize,
    required this.headerMac,
    this.hasExt = false,
  });
}

class ParsedHeaderResult {
  final CodogHeader header;
  final Uint8List rawHeaderWithoutMac;

  const ParsedHeaderResult(this.header, this.rawHeaderWithoutMac);
}

Uint8List encodeHeaderPrefix({
  required int version,
  required KeyMode keyMode,
  required int keyCount,
  required int flags,
  required int argon2MKib,
  required int argon2TCost,
  required int argon2PCost,
  required int chunkSize,
  required Uint8List fileSalt,
  required Uint8List payloadNoncePfx,
  required int slotCount,
}) {
  final bytes = Uint8List(kPrefixSize);
  final bd = ByteData.sublistView(bytes);
  bytes.setRange(0, 4, kCodogMagic);
  bd.setUint8(4, version);
  bd.setUint8(5, keyMode.code);
  bd.setUint8(6, keyCount);
  bd.setUint8(7, flags);
  bd.setUint32(8, argon2MKib, Endian.little);
  bd.setUint32(12, argon2TCost, Endian.little);
  bd.setUint32(16, argon2PCost, Endian.little);
  bd.setUint32(20, chunkSize, Endian.little);
  bytes.setRange(24, 40, fileSalt);
  bytes.setRange(40, 43, payloadNoncePfx);
  bd.setUint8(43, slotCount);
  return bytes;
}

void validateHeaderParams({
  required KeyMode keyMode,
  required int keyCount,
  required int flags,
  required int argon2MKib,
  required int argon2TCost,
  required int argon2PCost,
  required int chunkSize,
  required int slotCount,
  bool fromUntrusted = false,
}) {
  Never fail(String msg) {
    if (fromUntrusted) {
      throw CorruptedHeaderException(msg);
    }
    throw InvalidConfigException(msg);
  }

  if ((flags & ~kAllowedFlagsMask) != 0) {
    fail('Unsupported header flags: 0x${flags.toRadixString(16)}');
  }

  if (keyMode == KeyMode.or) {
    if (keyCount < kMinKeysOr || keyCount > kMaxKeys) {
      fail('OR mode requires $kMinKeysOr..$kMaxKeys keys, got $keyCount');
    }
    if (slotCount != keyCount) {
      fail('OR mode slot_count ($slotCount) must equal key_count ($keyCount)');
    }
  } else {
    if (keyCount < kMinKeysAnd || keyCount > kMaxKeys) {
      fail('AND mode requires $kMinKeysAnd..$kMaxKeys keys, got $keyCount');
    }
    if (slotCount != 1) {
      fail('AND mode slot_count must be 1, got $slotCount');
    }
  }

  if (argon2MKib < kMinArgon2MKib || argon2MKib > kMaxArgon2MKib) {
    fail('argon2_m_kib ($argon2MKib) out of allowed bounds');
  }
  if (argon2TCost < kMinArgon2TCost || argon2TCost > kMaxArgon2TCost) {
    fail('argon2_t_cost ($argon2TCost) out of allowed bounds');
  }
  if (argon2PCost < kMinArgon2PCost || argon2PCost > kMaxArgon2PCost) {
    fail('argon2_p_cost ($argon2PCost) out of allowed bounds');
  }
  if (chunkSize < kMinChunkSize || chunkSize > kMaxChunkSize) {
    fail('chunk_size ($chunkSize) out of allowed bounds');
  }
}

Future<Uint8List> readExactOrEof(RandomAccessFile raf, int length) async {
  final builder = BytesBuilder(copy: false);
  var remaining = length;
  while (remaining > 0) {
    final chunk = await raf.read(remaining);
    if (chunk.isEmpty) break;
    builder.add(chunk);
    remaining -= chunk.length;
  }
  return builder.takeBytes();
}

Future<ParsedHeaderResult> readHeader(RandomAccessFile raf) async {
  final prefixBytes = await readExactOrEof(raf, kPrefixSize);
  if (prefixBytes.length < 4 ||
      prefixBytes[0] != kCodogMagic[0] ||
      prefixBytes[1] != kCodogMagic[1] ||
      prefixBytes[2] != kCodogMagic[2] ||
      prefixBytes[3] != kCodogMagic[3]) {
    throw const InvalidFormatException(
      '不是有效的 codog 加密文件（缺少 CDG1 魔数头）',
    );
  }
  if (prefixBytes.length < kPrefixSize) {
    throw const CorruptedHeaderException('加密文件头不完整或已损坏');
  }

  final bd = ByteData.sublistView(prefixBytes);
  final version = bd.getUint8(4);
  if (version != kCodogVersion) {
    throw UnsupportedVersionException('不支持的 codog 协议版本: $version');
  }

  final keyMode = KeyMode.fromCode(bd.getUint8(5));
  final keyCount = bd.getUint8(6);
  final flags = bd.getUint8(7);
  final argon2MKib = bd.getUint32(8, Endian.little);
  final argon2TCost = bd.getUint32(12, Endian.little);
  final argon2PCost = bd.getUint32(16, Endian.little);
  final chunkSize = bd.getUint32(20, Endian.little);
  final fileSalt = Uint8List.fromList(prefixBytes.sublist(24, 40));
  final payloadNoncePfx = Uint8List.fromList(prefixBytes.sublist(40, 43));
  final slotCount = bd.getUint8(43);

  validateHeaderParams(
    keyMode: keyMode,
    keyCount: keyCount,
    flags: flags,
    argon2MKib: argon2MKib,
    argon2TCost: argon2TCost,
    argon2PCost: argon2PCost,
    chunkSize: chunkSize,
    slotCount: slotCount,
    fromUntrusted: true,
  );

  final slotsBytesLen = kSlotSize * slotCount;
  final slotsRaw = await readExactOrEof(raf, slotsBytesLen);
  if (slotsRaw.length != slotsBytesLen) {
    throw const CorruptedHeaderException('密钥槽位数据截断');
  }

  final slots = <KeySlot>[];
  for (var i = 0; i < slotCount; i++) {
    slots.add(
      KeySlot.decode(
        Uint8List.sublistView(slotsRaw, i * kSlotSize, (i + 1) * kSlotSize),
      ),
    );
  }

  final headerMac = await readExactOrEof(raf, kHeaderMacLen);
  if (headerMac.length != kHeaderMacLen) {
    throw const CorruptedHeaderException('文件头校验码截断');
  }

  final rawWithoutMac = Uint8List(kPrefixSize + slotsBytesLen);
  rawWithoutMac.setRange(0, kPrefixSize, prefixBytes);
  rawWithoutMac.setRange(kPrefixSize, kPrefixSize + slotsBytesLen, slotsRaw);

  final header = CodogHeader(
    version: version,
    keyMode: keyMode,
    keyCount: keyCount,
    flags: flags,
    argon2MKib: argon2MKib,
    argon2TCost: argon2TCost,
    argon2PCost: argon2PCost,
    chunkSize: chunkSize,
    fileSalt: fileSalt,
    payloadNoncePfx: payloadNoncePfx,
    slots: slots,
    headerMac: headerMac,
  );

  return ParsedHeaderResult(header, rawWithoutMac);
}

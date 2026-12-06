import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:path/path.dart' as p;

import 'errors.dart';
import 'format.dart';
import 'kdf.dart';

const int kMinPadBytes = 128;
const int kMaxPadBytes = 4096;

typedef ProgressCallback = void Function(int processed, int total);
typedef CancelCheck = bool Function();

class EncryptOptions {
  final List<String> keys;
  final KeyMode keyMode;
  final bool enablePadding;
  final int argon2MKib;
  final int argon2TCost;
  final int argon2PCost;
  final int chunkSize;

  const EncryptOptions({
    required this.keys,
    this.keyMode = KeyMode.or,
    this.enablePadding = false,
    this.argon2MKib = kDefaultArgon2MKib,
    this.argon2TCost = kDefaultArgon2TCost,
    this.argon2PCost = kDefaultArgon2PCost,
    this.chunkSize = kDefaultChunkSize,
  });
}

class EncryptResult {
  final String outputPath;
  final int inputBytes;
  final int outputBytes;
  final KeyMode keyMode;
  final int keyCount;
  final bool isPadded;

  const EncryptResult({
    required this.outputPath,
    required this.inputBytes,
    required this.outputBytes,
    required this.keyMode,
    required this.keyCount,
    required this.isPadded,
  });
}

class DecryptOptions {
  final List<String> keys;

  const DecryptOptions({required this.keys});
}

class DecryptResult {
  final String outputPath;
  final int inputBytes;
  final int outputBytes;
  final KeyMode keyMode;
  final int keyCount;

  const DecryptResult({
    required this.outputPath,
    required this.inputBytes,
    required this.outputBytes,
    required this.keyMode,
    required this.keyCount,
  });
}

final Random _padRng = Random.secure();

Uint8List _chunkMeta(int chunkIdx, bool isFinal) {
  final meta = Uint8List(9);
  final bd = ByteData.sublistView(meta);
  final low = chunkIdx & 0xFFFFFFFF;
  final high = (chunkIdx ~/ 0x100000000) & 0xFFFFFFFF;
  bd.setUint32(0, low, Endian.little);
  bd.setUint32(4, high, Endian.little);
  bd.setUint8(8, isFinal ? 1 : 0);
  return meta;
}

Uint8List _concat(Uint8List a, Uint8List b) {
  final out = Uint8List(a.length + b.length);
  out.setRange(0, a.length, a);
  out.setRange(a.length, out.length, b);
  return out;
}

Uint8List _makePadTail(int chunkSize) {
  final maxPad = min(kMaxPadBytes, chunkSize - 2);
  final padLen = _padRng.nextInt(maxPad - kMinPadBytes + 1) + kMinPadBytes;
  final out = Uint8List(padLen + 2);
  out.setRange(0, padLen, randomBytes(padLen));
  final bd = ByteData.sublistView(out, padLen);
  bd.setUint16(0, padLen, Endian.little);
  return out;
}

String _makeTempPath(String outputPath) {
  final hex = randomBytes(8).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  return p.join(p.dirname(outputPath), '.codog_tmp_$hex.part');
}

Future<void> _cleanupFile(String? path) async {
  if (path == null) return;
  try {
    final f = File(path);
    if (await f.exists()) {
      await f.delete();
    }
  } catch (_) {}
}

void _checkCancel(CancelCheck? isCancelled) {
  if (isCancelled != null && isCancelled()) {
    throw const CancelledException('任务已取消');
  }
}

Future<FileInspectInfo> inspectFile(String filePath) async {
  final file = File(filePath);
  if (!await file.exists()) {
    throw FileSystemException('找不到文件', filePath);
  }
  final fileSize = await file.length();
  final raf = await file.open(mode: FileMode.read);
  try {
    final parsed = await readHeader(raf);
    final h = parsed.header;
    final requiredInput = h.keyMode == KeyMode.or ? 1 : h.keyCount;
    return FileInspectInfo(
      version: h.version,
      keyMode: h.keyMode,
      keyCount: h.keyCount,
      requiredInputKeys: requiredInput,
      isPadded: h.isPadded,
      argon2MKib: h.argon2MKib,
      argon2TCost: h.argon2TCost,
      argon2PCost: h.argon2PCost,
      chunkSize: h.chunkSize,
      headerSize: h.totalSize,
      fileSize: fileSize,
    );
  } finally {
    await raf.close();
  }
}

Future<EncryptResult> encryptFile(
  String inputPath,
  String outputPath,
  EncryptOptions options, {
  ProgressCallback? onProgress,
  CancelCheck? isCancelled,
}) async {
  final src = File(inputPath);
  final dst = File(outputPath);

  if (!await src.exists()) {
    throw FileSystemException('待加密文件不存在', inputPath);
  }
  if (p.canonicalize(src.path) == p.canonicalize(dst.path)) {
    throw const InvalidConfigException('输出路径不能与原文件路径相同');
  }

  final encodedKeys = validateKeysForEncrypt(options.keys, options.keyMode);
  final keyCount = encodedKeys.length;
  final slotCount = options.keyMode == KeyMode.or ? keyCount : 1;
  final flags = options.enablePadding ? kFlagPadded : kFlagNone;

  validateHeaderParams(
    keyMode: options.keyMode,
    keyCount: keyCount,
    flags: flags,
    argon2MKib: options.argon2MKib,
    argon2TCost: options.argon2TCost,
    argon2PCost: options.argon2PCost,
    chunkSize: options.chunkSize,
    slotCount: slotCount,
    fromUntrusted: false,
  );

  await dst.parent.create(recursive: true);
  final inputSize = await src.length();
  onProgress?.call(0, inputSize);
  _checkCancel(isCancelled);

  final fek = randomBytes(kFekLen);
  Uint8List? payloadKey;
  String? tmpPath;

  try {
    final fileSalt = randomBytes(kSaltLen);
    final payloadNoncePfx = randomBytes(kPayloadNoncePrefixLen);
    final headerPrefix = encodeHeaderPrefix(
      version: kCodogVersion,
      keyMode: options.keyMode,
      keyCount: keyCount,
      flags: flags,
      argon2MKib: options.argon2MKib,
      argon2TCost: options.argon2TCost,
      argon2PCost: options.argon2PCost,
      chunkSize: options.chunkSize,
      fileSalt: fileSalt,
      payloadNoncePfx: payloadNoncePfx,
      slotCount: slotCount,
    );

    _checkCancel(isCancelled);
    final slots = await wrapFekSlots(
      fek: fek,
      encodedKeys: encodedKeys,
      keyMode: options.keyMode,
      headerPrefix: headerPrefix,
      fileSalt: fileSalt,
      argon2MKib: options.argon2MKib,
      argon2TCost: options.argon2TCost,
      argon2PCost: options.argon2PCost,
    );

    final rawBuilder = BytesBuilder(copy: false)..add(headerPrefix);
    for (final slot in slots) {
      rawBuilder.add(slot.encode());
    }
    final rawHeaderWithoutMac = rawBuilder.takeBytes();
    final headerMac = await computeHeaderMac(fek, fileSalt, rawHeaderWithoutMac);
    payloadKey = await derivePayloadKey(fek, headerMac);

    final aead = Chacha20.poly1305Aead();
    final secretKey = SecretKey(payloadKey);
    final chunkSize = options.chunkSize;
    tmpPath = _makeTempPath(outputPath);

    Future<Uint8List> encryptChunk(int chunkIdx, bool isFinal, Uint8List pt) {
      final meta = _chunkMeta(chunkIdx, isFinal);
      final nonce = _concat(payloadNoncePfx, meta);
      final aad = _concat(headerMac, meta);
      return aeadEncryptCombined(
        aead: aead,
        key: secretKey,
        nonce: nonce,
        plaintext: pt,
        aad: aad,
      );
    }

    final fin = await src.open(mode: FileMode.read);
    final fout = await File(tmpPath).open(mode: FileMode.write);
    var processed = 0;
    var chunkIdx = 0;

    try {
      await fout.writeFrom(rawHeaderWithoutMac);
      await fout.writeFrom(headerMac);

      var buf = await readExactOrEof(fin, chunkSize);
      if (buf.isEmpty) {
        _checkCancel(isCancelled);
        final pt = options.enablePadding ? _makePadTail(chunkSize) : Uint8List(0);
        await fout.writeFrom(await encryptChunk(0, true, pt));
      } else {
        while (true) {
          _checkCancel(isCancelled);
          final lookahead = await readExactOrEof(fin, 1);
          if (lookahead.isNotEmpty) {
            await fout.writeFrom(await encryptChunk(chunkIdx, false, buf));
            processed += buf.length;
            onProgress?.call(processed, inputSize);
            chunkIdx++;
            final rest = await readExactOrEof(fin, chunkSize - 1);
            buf = _concat(lookahead, rest);
          } else {
            if (!options.enablePadding) {
              await fout.writeFrom(await encryptChunk(chunkIdx, true, buf));
            } else {
              final padTail = _makePadTail(chunkSize);
              if (buf.length + padTail.length <= chunkSize) {
                await fout.writeFrom(await encryptChunk(chunkIdx, true, _concat(buf, padTail)));
              } else {
                await fout.writeFrom(await encryptChunk(chunkIdx, false, buf));
                chunkIdx++;
                await fout.writeFrom(await encryptChunk(chunkIdx, true, padTail));
              }
            }
            processed += buf.length;
            onProgress?.call(processed, inputSize);
            break;
          }
        }
      }
      await fout.flush();
    } finally {
      await fin.close();
      await fout.close();
    }

    if (await dst.exists()) {
      await dst.delete();
    }
    await File(tmpPath).rename(dst.path);
    tmpPath = null;
    final outputSize = await dst.length();

    return EncryptResult(
      outputPath: dst.path,
      inputBytes: inputSize,
      outputBytes: outputSize,
      keyMode: options.keyMode,
      keyCount: keyCount,
      isPadded: options.enablePadding,
    );
  } catch (_) {
    await _cleanupFile(tmpPath);
    rethrow;
  } finally {
    wipeBytes(fek);
    wipeBytes(payloadKey);
  }
}

Future<DecryptResult> decryptFile(
  String inputPath,
  String outputPath,
  DecryptOptions options, {
  ProgressCallback? onProgress,
  CancelCheck? isCancelled,
}) async {
  final src = File(inputPath);
  final dst = File(outputPath);

  if (!await src.exists()) {
    throw FileSystemException('加密文件不存在', inputPath);
  }
  if (p.canonicalize(src.path) == p.canonicalize(dst.path)) {
    throw const InvalidConfigException('输出路径不能与原文件路径相同');
  }

  final inputSize = await src.length();
  onProgress?.call(0, inputSize);
  _checkCancel(isCancelled);

  Uint8List? fek;
  Uint8List? payloadKey;
  String? tmpPath;

  try {
    final fin = await src.open(mode: FileMode.read);
    RandomAccessFile? fout;
    late CodogHeader header;
    var outputBytes = 0;

    try {
      final parsed = await readHeader(fin);
      header = parsed.header;
      final encodedKeys = validateKeysForDecrypt(options.keys, header);

      _checkCancel(isCancelled);
      fek = await unwrapFek(
        header: header,
        rawHeaderWithoutMac: parsed.rawHeaderWithoutMac,
        encodedKeys: encodedKeys,
      );
      payloadKey = await derivePayloadKey(fek, header.headerMac);

      final aead = Chacha20.poly1305Aead();
      final secretKey = SecretKey(payloadKey);
      final ctChunkLen = header.chunkSize + kTagLen;

      await dst.parent.create(recursive: true);
      tmpPath = _makeTempPath(outputPath);
      fout = await File(tmpPath).open(mode: FileMode.write);

      var processed = header.totalSize;
      var chunkIdx = 0;

      var ctBuf = await readExactOrEof(fin, ctChunkLen);
      if (ctBuf.isEmpty) {
        throw const TruncatedFileException('加密文件正文为空或已截断');
      }

      while (true) {
        _checkCancel(isCancelled);
        final lookahead = await readExactOrEof(fin, 1);
        final isFinal = lookahead.isEmpty;

        if (!isFinal && ctBuf.length != ctChunkLen) {
          throw const TamperedPayloadException('密文分块长度异常（文件已损坏）');
        }

        final meta = _chunkMeta(chunkIdx, isFinal);
        final nonce = _concat(header.payloadNoncePfx, meta);
        final aad = _concat(header.headerMac, meta);

        Uint8List pt;
        try {
          pt = await aeadDecryptCombined(
            aead: aead,
            key: secretKey,
            nonce: nonce,
            ciphertextWithTag: ctBuf,
            aad: aad,
          );
        } catch (_) {
          throw TamperedPayloadException(
            '第 $chunkIdx 块密文认证失败（文件可能已被篡改、损坏或截断）',
          );
        }

        if (isFinal && header.isPadded) {
          if (pt.length < 2) {
            throw const TamperedPayloadException('尾部填充格式损坏');
          }
          final padLen = ByteData.sublistView(pt, pt.length - 2).getUint16(0, Endian.little);
          if (padLen + 2 > pt.length) {
            throw const TamperedPayloadException('尾部填充长度非法');
          }
          pt = Uint8List.sublistView(pt, 0, pt.length - 2 - padLen);
        }

        if (pt.isNotEmpty) {
          await fout.writeFrom(pt);
          outputBytes += pt.length;
        }

        processed += ctBuf.length;
        onProgress?.call(min(processed, inputSize), inputSize);

        if (isFinal) break;

        chunkIdx++;
        final rest = await readExactOrEof(fin, ctChunkLen - 1);
        ctBuf = _concat(lookahead, rest);
      }

      await fout.flush();
    } finally {
      await fin.close();
      await fout?.close();
    }

    if (await dst.exists()) {
      await dst.delete();
    }
    await File(tmpPath).rename(dst.path);
    tmpPath = null;

    return DecryptResult(
      outputPath: dst.path,
      inputBytes: inputSize,
      outputBytes: outputBytes,
      keyMode: header.keyMode,
      keyCount: header.keyCount,
    );
  } catch (_) {
    await _cleanupFile(tmpPath);
    rethrow;
  } finally {
    wipeBytes(fek);
    wipeBytes(payloadKey);
  }
}

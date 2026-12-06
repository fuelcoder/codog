import 'dart:async';
import 'dart:isolate';

import 'cipher.dart';
import 'errors.dart';
import 'format.dart';

/// Handle returned by [CryptoIsolateRunner] allowing cooperative cancellation.
class CryptoTaskHandle<T> {
  final Future<T> future;
  final void Function() cancel;

  const CryptoTaskHandle({required this.future, required this.cancel});
}

/// Runs streaming encrypt/decrypt on a background Dart Isolate so the UI never janks.
class CryptoIsolateRunner {
  static CryptoTaskHandle<EncryptResult> runEncrypt({
    required String inputPath,
    required String outputPath,
    required EncryptOptions options,
    ProgressCallback? onProgress,
  }) {
    final completer = Completer<EncryptResult>();
    final receivePort = ReceivePort();
    SendPort? cancelPort;
    var cancelledBeforeReady = false;

    void cancel() {
      if (cancelPort != null) {
        cancelPort!.send('cancel');
      } else {
        cancelledBeforeReady = true;
      }
    }

    receivePort.listen((message) {
      if (message is SendPort) {
        cancelPort = message;
        if (cancelledBeforeReady) {
          cancelPort!.send('cancel');
        }
      } else if (message is Map<String, Object?>) {
        final type = message['type'];
        if (type == 'progress') {
          onProgress?.call(message['done']! as int, message['total']! as int);
        } else if (type == 'ok') {
          receivePort.close();
          if (!completer.isCompleted) {
            completer.complete(
              EncryptResult(
                outputPath: message['outputPath']! as String,
                inputBytes: message['inputBytes']! as int,
                outputBytes: message['outputBytes']! as int,
                keyMode: KeyMode.fromCode(message['keyMode']! as int),
                keyCount: message['keyCount']! as int,
                isPadded: message['isPadded']! as bool,
              ),
            );
          }
        } else if (type == 'err') {
          receivePort.close();
          if (!completer.isCompleted) {
            completer.completeError(CodogException(message['message']! as String));
          }
        }
      }
    });

    Isolate.spawn(
      _encryptEntry,
      {
        'sendPort': receivePort.sendPort,
        'inputPath': inputPath,
        'outputPath': outputPath,
        'keys': options.keys,
        'keyMode': options.keyMode.code,
        'enablePadding': options.enablePadding,
        'argon2MKib': options.argon2MKib,
        'argon2TCost': options.argon2TCost,
        'argon2PCost': options.argon2PCost,
        'chunkSize': options.chunkSize,
      },
    ).catchError((Object err) {
      receivePort.close();
      if (!completer.isCompleted) {
        completer.completeError(err);
      }
      return Isolate.current;
    });

    return CryptoTaskHandle(future: completer.future, cancel: cancel);
  }

  static CryptoTaskHandle<DecryptResult> runDecrypt({
    required String inputPath,
    required String outputPath,
    required DecryptOptions options,
    ProgressCallback? onProgress,
  }) {
    final completer = Completer<DecryptResult>();
    final receivePort = ReceivePort();
    SendPort? cancelPort;
    var cancelledBeforeReady = false;

    void cancel() {
      if (cancelPort != null) {
        cancelPort!.send('cancel');
      } else {
        cancelledBeforeReady = true;
      }
    }

    receivePort.listen((message) {
      if (message is SendPort) {
        cancelPort = message;
        if (cancelledBeforeReady) {
          cancelPort!.send('cancel');
        }
      } else if (message is Map<String, Object?>) {
        final type = message['type'];
        if (type == 'progress') {
          onProgress?.call(message['done']! as int, message['total']! as int);
        } else if (type == 'ok') {
          receivePort.close();
          if (!completer.isCompleted) {
            completer.complete(
              DecryptResult(
                outputPath: message['outputPath']! as String,
                inputBytes: message['inputBytes']! as int,
                outputBytes: message['outputBytes']! as int,
                keyMode: KeyMode.fromCode(message['keyMode']! as int),
                keyCount: message['keyCount']! as int,
              ),
            );
          }
        } else if (type == 'err') {
          receivePort.close();
          if (!completer.isCompleted) {
            completer.completeError(CodogException(message['message']! as String));
          }
        }
      }
    });

    Isolate.spawn(
      _decryptEntry,
      {
        'sendPort': receivePort.sendPort,
        'inputPath': inputPath,
        'outputPath': outputPath,
        'keys': options.keys,
      },
    ).catchError((Object err) {
      receivePort.close();
      if (!completer.isCompleted) {
        completer.completeError(err);
      }
      return Isolate.current;
    });

    return CryptoTaskHandle(future: completer.future, cancel: cancel);
  }
}

Future<void> _encryptEntry(Map<String, Object?> args) async {
  final sendPort = args['sendPort']! as SendPort;
  final controlPort = ReceivePort();
  var cancelled = false;
  controlPort.listen((msg) {
    if (msg == 'cancel') cancelled = true;
  });
  sendPort.send(controlPort.sendPort);

  try {
    final res = await encryptFile(
      args['inputPath']! as String,
      args['outputPath']! as String,
      EncryptOptions(
        keys: (args['keys']! as List).cast<String>(),
        keyMode: KeyMode.fromCode(args['keyMode']! as int),
        enablePadding: args['enablePadding']! as bool,
        argon2MKib: args['argon2MKib']! as int,
        argon2TCost: args['argon2TCost']! as int,
        argon2PCost: args['argon2PCost']! as int,
        chunkSize: args['chunkSize']! as int,
      ),
      onProgress: (done, total) => sendPort.send({
        'type': 'progress',
        'done': done,
        'total': total,
      }),
      isCancelled: () => cancelled,
    );
    sendPort.send({
      'type': 'ok',
      'outputPath': res.outputPath,
      'inputBytes': res.inputBytes,
      'outputBytes': res.outputBytes,
      'keyMode': res.keyMode.code,
      'keyCount': res.keyCount,
      'isPadded': res.isPadded,
    });
  } catch (err) {
    sendPort.send({'type': 'err', 'message': err.toString()});
  } finally {
    controlPort.close();
  }
}

Future<void> _decryptEntry(Map<String, Object?> args) async {
  final sendPort = args['sendPort']! as SendPort;
  final controlPort = ReceivePort();
  var cancelled = false;
  controlPort.listen((msg) {
    if (msg == 'cancel') cancelled = true;
  });
  sendPort.send(controlPort.sendPort);

  try {
    final res = await decryptFile(
      args['inputPath']! as String,
      args['outputPath']! as String,
      DecryptOptions(keys: (args['keys']! as List).cast<String>()),
      onProgress: (done, total) => sendPort.send({
        'type': 'progress',
        'done': done,
        'total': total,
      }),
      isCancelled: () => cancelled,
    );
    sendPort.send({
      'type': 'ok',
      'outputPath': res.outputPath,
      'inputBytes': res.inputBytes,
      'outputBytes': res.outputBytes,
      'keyMode': res.keyMode.code,
      'keyCount': res.keyCount,
    });
  } catch (err) {
    sendPort.send({'type': 'err', 'message': err.toString()});
  } finally {
    controlPort.close();
  }
}

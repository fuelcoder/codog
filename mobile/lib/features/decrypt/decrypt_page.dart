import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';

import '../../core/crypto/cipher.dart';
import '../../core/crypto/format.dart';
import '../../core/crypto/isolate_runner.dart';
import '../../core/crypto/kdf.dart';
import '../../core/crypto/keyfile.dart';
import '../../core/crypto/naming.dart';
import '../../theme/codog_theme.dart';
import '../../widgets/codog_widgets.dart';

const List<(String, String)> _commonExtensions = [
  ('无后缀', ''),
  ('.png', 'png'),
  ('.jpg', 'jpg'),
  ('.pdf', 'pdf'),
  ('.mp4', 'mp4'),
  ('.zip', 'zip'),
  ('.docx', 'docx'),
  ('.txt', 'txt'),
];

enum _DecryptMethod { passphrase, keyfile }

class DecryptPage extends StatefulWidget {
  const DecryptPage({super.key});

  @override
  State<DecryptPage> createState() => _DecryptPageState();
}

class _DecryptPageState extends State<DecryptPage> {
  String? _selectedPath;
  String? _selectedName;
  int? _selectedSize;
  FileInspectInfo? _inspectInfo;
  String? _inspectMessage;
  StatusKind _inspectKind = StatusKind.info;

  _DecryptMethod _method = _DecryptMethod.passphrase;
  final List<TextEditingController> _keyCtrls = [];
  String? _keyFilePath;
  String? _keyFileName;
  KeyFileInspectInfo? _keyFileInfo;
  String? _keyFileMsg;
  StatusKind _keyFileKind = StatusKind.info;

  final TextEditingController _nameCtrl = TextEditingController();
  final TextEditingController _extCtrl = TextEditingController();

  bool _busy = false;
  double _progress = 0;
  CryptoTaskHandle<DecryptResult>? _taskHandle;
  String? _statusText;
  StatusKind _statusKind = StatusKind.info;
  String? _lastOutputPath;

  @override
  void dispose() {
    for (final c in _keyCtrls) {
      c.dispose();
    }
    _nameCtrl.dispose();
    _extCtrl.dispose();
    super.dispose();
  }

  void _rebuildKeyControllers(int count) {
    for (final c in _keyCtrls) {
      c.dispose();
    }
    _keyCtrls
      ..clear()
      ..addAll(List.generate(count, (_) => TextEditingController()));
  }

  Future<void> _pickEncryptedFile() async {
    final files = await FilePicker.pickFiles(type: FileType.any);
    if (files.isEmpty) return;
    final file = files.first;
    final path = file.path;
    if (path == null) return;
    final size = await File(path).length();

    try {
      final info = await inspectFile(path);
      if (!mounted) return;

      final String modeDesc;
      if (info.keyMode == KeyMode.or && info.keyCount == 1) {
        modeDesc = '单密钥模式';
      } else if (info.keyMode == KeyMode.or) {
        modeDesc = '多密钥模式 · 任一密钥可解 (OR · 共 ${info.keyCount} 把)';
      } else {
        modeDesc = '多密钥模式 · 全部密钥必填 (AND · 需全部 ${info.keyCount} 把)';
      }
      final mMib = info.argon2MKib ~/ 1024;
      final padTag = info.isPadded ? ' · 随机体积填充' : '';
      final extTag = info.hasExt ? ' · 内置加密后缀' : '';

      final stem = file.name.toLowerCase().endsWith('.codog')
          ? p.basenameWithoutExtension(file.name)
          : file.name;

      setState(() {
        _selectedPath = path;
        _selectedName = file.name;
        _selectedSize = size;
        _inspectInfo = info;
        _inspectKind = StatusKind.info;
        _inspectMessage =
            '已识别 codog v${info.version} 文件 · $modeDesc · Argon2id $mMib MiB$padTag$extTag';
        _rebuildKeyControllers(info.requiredInputKeys);
        _nameCtrl.text = '${stem}_decrypted';
        _statusText = null;
        _lastOutputPath = null;
        _refreshKeyFileMatch();
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _selectedPath = path;
        _selectedName = file.name;
        _selectedSize = size;
        _inspectInfo = null;
        _inspectKind = StatusKind.error;
        _inspectMessage = '无法识别为有效的 codog 加密文件：$err';
        _rebuildKeyControllers(0);
        _statusText = null;
        _lastOutputPath = null;
        _refreshKeyFileMatch();
      });
    }
  }

  Future<void> _pickKeyFile() async {
    final files = await FilePicker.pickFiles(type: FileType.any);
    if (files.isEmpty) return;
    final file = files.first;
    final path = file.path;
    if (path == null) return;
    try {
      final kfInfo = await inspectKeyFile(path);
      if (!mounted) return;
      setState(() {
        _keyFilePath = path;
        _keyFileName = file.name;
        _keyFileInfo = kfInfo;
        _refreshKeyFileMatch();
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _keyFilePath = null;
        _keyFileName = file.name;
        _keyFileInfo = null;
        _keyFileKind = StatusKind.error;
        _keyFileMsg = '无效的密钥文件：$err';
      });
    }
  }

  void _refreshKeyFileMatch() {
    final kf = _keyFileInfo;
    if (kf == null) return;
    if (_inspectInfo == null) {
      _keyFileKind = StatusKind.info;
      _keyFileMsg = '已读取有效密钥文件，请先选择密文文件';
    } else if (constantTimeEquals(kf.targetMac, _inspectInfo!.headerMac)) {
      _keyFileKind = StatusKind.success;
      _keyFileMsg = '密钥文件与当前密文完全匹配，可直接点击「开始解密」';
    } else {
      _keyFileKind = StatusKind.error;
      _keyFileMsg = '该密钥文件与当前选中的密文文件不匹配！';
    }
  }

  Future<void> _startDecrypt() async {
    if (_selectedPath == null || _inspectInfo == null) {
      _showToast('请先选择有效的 codog 加密文件');
      return;
    }

    final autoExt = _inspectInfo!.hasExt;
    late final DecryptOptions options;
    if (_method == _DecryptMethod.keyfile) {
      if (_keyFilePath == null || _keyFileInfo == null) {
        _showToast('请先选择有效的 codog 密钥文件');
        return;
      }
      if (!constantTimeEquals(_keyFileInfo!.targetMac, _inspectInfo!.headerMac)) {
        _showToast('所选密钥文件与当前密文不匹配');
        return;
      }
      options = DecryptOptions(
        keyFilePath: _keyFilePath,
        autoRestoreExtension: autoExt,
      );
    } else {
      final keys = _keyCtrls.map((c) => c.text).toList();
      if (keys.any((k) => k.isEmpty)) {
        _showToast('请完整填写所有密钥输入框');
        return;
      }
      if (_inspectInfo!.keyMode == KeyMode.and && keys.toSet().length != keys.length) {
        _showToast('AND 模式需要输入彼此不同的全部密钥');
        return;
      }
      options = DecryptOptions(keys: keys, autoRestoreExtension: autoExt);
    }

    final docsDir = await getApplicationDocumentsDirectory();
    final outDir = Directory(p.join(docsDir.path, 'codog_decrypted'));
    await outDir.create(recursive: true);

    final stem = _nameCtrl.text.trim().isEmpty
        ? '${_selectedName ?? "codog"}_decrypted'
        : _nameCtrl.text.trim();
    final ext = autoExt ? '' : normalizeExtension(_extCtrl.text);
    final outPath = await resolveUniqueOutputPath(outDir.path, stem, extension: ext);

    setState(() {
      _busy = true;
      _progress = 0;
      _lastOutputPath = null;
      _statusKind = StatusKind.info;
      _statusText = '正在验证密钥并流式解密...';
    });

    final handle = CryptoIsolateRunner.runDecrypt(
      inputPath: _selectedPath!,
      outputPath: outPath,
      options: options,
      onProgress: (done, total) {
        if (!mounted) return;
        setState(() => _progress = total <= 0 ? 1.0 : (done / total).clamp(0.0, 1.0));
      },
    );
    _taskHandle = handle;

    try {
      final result = await handle.future;
      if (!mounted) return;
      setState(() {
        _busy = false;
        _progress = 1.0;
        _lastOutputPath = result.outputPath;
        _statusKind = StatusKind.success;
        _statusText =
            '解密成功！已输出：${p.basename(result.outputPath)}（${formatBytes(result.outputBytes)}）';
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _statusKind = StatusKind.error;
        _statusText = '解密失败：$err';
      });
    } finally {
      _taskHandle = null;
    }
  }

  Future<void> _shareOutput(BuildContext btnContext) async {
    if (_lastOutputPath == null) return;
    await SharePlus.instance.share(
      ShareParams(
        files: [XFile(_lastOutputPath!)],
        text: p.basename(_lastOutputPath!),
        sharePositionOrigin: shareOriginFromContext(btnContext),
      ),
    );
  }

  void _showToast(String msg) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(msg),
        behavior: SnackBarBehavior.floating,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final info = _inspectInfo;
    final isSingle = info != null && info.keyMode == KeyMode.or && info.keyCount == 1;

    return CodogResponsiveListView(
      children: [
        // Card 1: Encrypted file
        CodogCard(
          title: '1. 选择待解密文件',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              CodogFilePickerBox(
                placeholder: '点击选择密文文件（有无后缀均可）',
                fileName: _selectedName,
                fileSize: _selectedSize,
                onTap: _busy ? () {} : _pickEncryptedFile,
              ),
              if (_inspectMessage != null) ...[
                const SizedBox(height: 12),
                CodogStatusBanner(text: _inspectMessage!, kind: _inspectKind),
              ],
            ],
          ),
        ),
        const SizedBox(height: 14),

        // Card 2: Decrypt method (Passphrase OR Key File)
        CodogCard(
          title: '2. 解密方式与密钥',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              CodogSegmentedControl<_DecryptMethod>(
                options: const [
                  CodogSegmentOption(_DecryptMethod.passphrase, '输入密钥'),
                  CodogSegmentOption(_DecryptMethod.keyfile, '密钥文件'),
                ],
                value: _method,
                onChanged: (m) => setState(() => _method = m),
              ),
              const SizedBox(height: 12),
              if (_method == _DecryptMethod.passphrase) ...[
                if (info == null)
                  const Text(
                    '请先选择加密文件',
                    style: TextStyle(color: CodogColors.textMuted, fontSize: 12.5),
                  )
                else
                  for (var i = 0; i < _keyCtrls.length; i++) ...[
                    CodogKeyField(
                      label: isSingle ? '主密钥' : '密钥 ${i + 1}',
                      controller: _keyCtrls[i],
                      showStrength: false,
                      showGenerator: false,
                    ),
                    if (i < _keyCtrls.length - 1) const SizedBox(height: 10),
                  ],
              ] else ...[
                CodogSubCard(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              _keyFileName ?? '尚未选择密钥文件 (.codogkey / 无后缀)',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: _keyFileName != null
                                    ? CodogColors.textPrimary
                                    : CodogColors.textMuted,
                                fontSize: 13,
                                fontWeight: _keyFileName != null
                                    ? FontWeight.w700
                                    : FontWeight.w500,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          OutlinedButton(
                            onPressed: _busy ? null : _pickKeyFile,
                            child: const Text('选择密钥文件'),
                          ),
                        ],
                      ),
                      if (_keyFileMsg != null) ...[
                        const SizedBox(height: 10),
                        CodogStatusBanner(text: _keyFileMsg!, kind: _keyFileKind),
                      ] else ...[
                        const SizedBox(height: 8),
                        const Text(
                          '选择对应的加密密钥文件后即可直接解密，无需输入口令。',
                          style: TextStyle(color: CodogColors.textMuted, fontSize: 12.5),
                        ),
                      ],
                    ],
                  ),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 14),

        // Card 3: Output filename (& legacy manual extension fallback)
        CodogCard(
          title: '3. 解密输出设置',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: _nameCtrl,
                decoration: const InputDecoration(
                  labelText: '输出文件名（不含后缀）',
                ),
              ),
              if (info != null && info.hasExt) ...[
                const SizedBox(height: 10),
                const CodogStatusBanner(
                  text: '密文已加密保留原后缀，解密后将自动还原，无需手动指定。',
                  kind: StatusKind.info,
                ),
              ] else if (info != null && !info.hasExt) ...[
                const SizedBox(height: 10),
                TextField(
                  controller: _extCtrl,
                  decoration: const InputDecoration(
                    labelText: '解密后后缀（旧版密文未内置后缀，如 pdf / png，可留空）',
                  ),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: _commonExtensions.map((pair) {
                    final (label, extVal) = pair;
                    return ActionChip(
                      label: Text(label, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                      backgroundColor: CodogColors.softAccentBg,
                      side: const BorderSide(color: CodogColors.softAccentBorder),
                      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(13)),
                      onPressed: () => setState(() => _extCtrl.text = extVal),
                    );
                  }).toList(),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 16),

        // Actions
        Row(
          children: [
            Expanded(
              child: FilledButton.icon(
                onPressed: (_busy || info == null) ? null : _startDecrypt,
                icon: const Icon(Icons.lock_open_rounded, size: 19),
                label: const Text('开始解密'),
              ),
            ),
            if (_busy) ...[
              const SizedBox(width: 10),
              OutlinedButton(
                style: OutlinedButton.styleFrom(
                  foregroundColor: CodogColors.errorText,
                  backgroundColor: CodogColors.errorBg,
                  side: const BorderSide(color: CodogColors.errorBorder),
                ),
                onPressed: () => _taskHandle?.cancel(),
                child: const Text('取消'),
              ),
            ],
          ],
        ),
        if (_busy) ...[
          const SizedBox(height: 12),
          ClipRRect(
            borderRadius: BorderRadius.circular(8),
            child: LinearProgressIndicator(
              value: _progress,
              minHeight: 10,
              backgroundColor: const Color(0xFFE7F1FC),
              color: CodogColors.primary,
            ),
          ),
        ],
        if (_statusText != null) ...[
          const SizedBox(height: 12),
          CodogStatusBanner(text: _statusText!, kind: _statusKind),
        ],
        if (_lastOutputPath != null) ...[
          const SizedBox(height: 10),
          Builder(
            builder: (btnCtx) => OutlinedButton.icon(
              onPressed: () => _shareOutput(btnCtx),
              icon: const Icon(Icons.ios_share_rounded, size: 18),
              label: const Text('导出 / 保存还原文件 / 分享'),
            ),
          ),
        ],
      ],
    );
  }
}

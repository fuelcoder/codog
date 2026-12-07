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
import '../../core/crypto/naming.dart';
import '../../core/storage/dict_repository.dart';
import '../../theme/codog_theme.dart';
import '../../widgets/codog_widgets.dart';

enum _KeyScope { single, multi }
enum _NamingMode { dictionary, random, manual }

class EncryptPage extends StatefulWidget {
  final DictionaryRepository dictRepo;
  final int dictVersion;

  const EncryptPage({
    super.key,
    required this.dictRepo,
    required this.dictVersion,
  });

  @override
  State<EncryptPage> createState() => _EncryptPageState();
}

class _EncryptPageState extends State<EncryptPage> {
  String? _selectedPath;
  String? _selectedName;
  int? _selectedSize;

  _KeyScope _keyScope = _KeyScope.single;
  KeyMode _multiRule = KeyMode.or;
  final TextEditingController _singleKeyCtrl = TextEditingController();
  final List<TextEditingController> _multiKeyCtrls = [
    TextEditingController(),
    TextEditingController(),
  ];

  bool _hideExtension = true;
  bool _enablePadding = false;
  SecurityLevel _securityLevel = SecurityLevel.standard;

  _NamingMode _namingMode = _NamingMode.dictionary;
  int _randomLen = 12;
  bool _dictWithDigits = true;
  List<DictionaryData> _dictionaries = [];
  int _selectedDictIndex = 0;
  final TextEditingController _outputNameCtrl = TextEditingController();

  bool _busy = false;
  double _progress = 0;
  CryptoTaskHandle<EncryptResult>? _taskHandle;
  String? _statusText;
  StatusKind _statusKind = StatusKind.info;
  String? _lastOutputPath;
  EncryptResult? _lastEncryptResult;
  String? _lastKeyFilePath;
  bool _exportingKey = false;

  @override
  void initState() {
    super.initState();
    _loadDictionaries();
  }

  @override
  void didUpdateWidget(covariant EncryptPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.dictVersion != widget.dictVersion) {
      _loadDictionaries();
    }
  }

  @override
  void dispose() {
    _clearRetainedFek();
    _singleKeyCtrl.dispose();
    for (final c in _multiKeyCtrls) {
      c.dispose();
    }
    _outputNameCtrl.dispose();
    super.dispose();
  }

  void _clearRetainedFek() {
    wipeBytes(_lastEncryptResult?.retainedFek);
    _lastEncryptResult = null;
  }

  DictionaryData? get _currentDict {
    if (_dictionaries.isEmpty) return null;
    final idx = _selectedDictIndex.clamp(0, _dictionaries.length - 1);
    return _dictionaries[idx];
  }

  Future<void> _loadDictionaries() async {
    final prevId = _currentDict?.id;
    final loaded = await widget.dictRepo.listDictionaries();
    if (!mounted) return;
    setState(() {
      _dictionaries = loaded;
      _selectedDictIndex = 0;
      if (prevId != null) {
        final found = loaded.indexWhere((d) => d.id == prevId);
        if (found >= 0) _selectedDictIndex = found;
      }
      if (_outputNameCtrl.text.trim().isEmpty) {
        _regenerateName();
      }
    });
  }

  Future<void> _pickFile() async {
    final files = await FilePicker.pickFiles(type: FileType.any);
    if (files.isEmpty) return;
    final file = files.first;
    final path = file.path;
    if (path == null) return;
    final size = await File(path).length();
    if (!mounted) return;
    setState(() {
      _clearRetainedFek();
      _selectedPath = path;
      _selectedName = file.name;
      _selectedSize = size;
      _statusText = null;
      _lastOutputPath = null;
      _lastKeyFilePath = null;
      if (_outputNameCtrl.text.trim().isEmpty) {
        _regenerateName();
      }
    });
  }

  void _switchKeyScope(_KeyScope scope) {
    if (scope == _KeyScope.multi) {
      if (_singleKeyCtrl.text.isNotEmpty && _multiKeyCtrls.first.text.isEmpty) {
        _multiKeyCtrls.first.text = _singleKeyCtrl.text;
      }
    } else {
      if (_multiKeyCtrls.first.text.isNotEmpty && _singleKeyCtrl.text.isEmpty) {
        _singleKeyCtrl.text = _multiKeyCtrls.first.text;
      }
    }
    setState(() => _keyScope = scope);
  }

  void _addMultiKey() {
    if (_multiKeyCtrls.length >= kMaxKeys) {
      _showToast('多密钥模式最多支持 $kMaxKeys 把密钥');
      return;
    }
    setState(() => _multiKeyCtrls.add(TextEditingController()));
  }

  void _removeMultiKey(int idx) {
    if (_multiKeyCtrls.length <= 2) return;
    setState(() {
      final ctrl = _multiKeyCtrls.removeAt(idx);
      ctrl.dispose();
    });
  }

  void _regenerateName() {
    if (_namingMode == _NamingMode.random) {
      _outputNameCtrl.text = generateRandomName(length: _randomLen);
    } else if (_namingMode == _NamingMode.dictionary) {
      final d = _currentDict;
      if (d != null) {
        _outputNameCtrl.text = generateDictionaryName(
          d,
          withDigits: _dictWithDigits,
          digitCount: 4,
        );
      } else {
        _outputNameCtrl.text = generateRandomName();
      }
    }
  }

  void _onToggleDigits(bool checked) {
    setState(() => _dictWithDigits = checked);
    if (_namingMode != _NamingMode.dictionary) return;
    final current = _outputNameCtrl.text.trim();
    if (current.isEmpty) {
      _regenerateName();
      return;
    }
    final sep = _currentDict?.separator ?? '_';
    _outputNameCtrl.text = toggleTrailingDigits(
      currentText: current,
      separator: sep,
      withDigits: checked,
    );
  }

  Future<void> _openWordPicker() async {
    final dict = _currentDict;
    if (dict == null) return;
    final picked = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      backgroundColor: CodogColors.card,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(24)),
      ),
      builder: (ctx) => _WordPickerSheet(dictionary: dict),
    );
    if (picked != null && picked.isNotEmpty) {
      final sep = dict.separator.isEmpty ? '_' : dict.separator;
      setState(() {
        _outputNameCtrl.text = applyDictionaryWord(
          word: picked,
          currentText: _outputNameCtrl.text,
          separator: sep,
          withDigits: _dictWithDigits,
        );
      });
    }
  }

  Future<void> _startEncrypt() async {
    if (_selectedPath == null) {
      _showToast('请先选择待加密文件');
      return;
    }

    late final List<String> keys;
    late final KeyMode keyMode;
    if (_keyScope == _KeyScope.single) {
      if (_singleKeyCtrl.text.isEmpty) {
        _showToast('请输入加密主密钥');
        return;
      }
      keys = [_singleKeyCtrl.text];
      keyMode = KeyMode.or;
    } else {
      keys = _multiKeyCtrls.map((c) => c.text).toList();
      if (keys.any((k) => k.isEmpty)) {
        _showToast('请完整填写所有密钥输入框，或移除空行');
        return;
      }
      if (keys.toSet().length != keys.length) {
        _showToast('多密钥模式不允许输入重复密钥');
        return;
      }
      keyMode = _multiRule;
    }

    final docsDir = await getApplicationDocumentsDirectory();
    final outDir = Directory(p.join(docsDir.path, 'codog_output'));
    await outDir.create(recursive: true);

    final stem = _outputNameCtrl.text.trim().isEmpty
        ? generateRandomName()
        : _outputNameCtrl.text.trim();
    final ext = _hideExtension ? '' : 'codog';
    final outPath = await resolveUniqueOutputPath(outDir.path, stem, extension: ext);

    final options = EncryptOptions(
      keys: keys,
      keyMode: keyMode,
      enablePadding: _enablePadding,
      argon2MKib: _securityLevel.memoryKib,
      argon2TCost: _securityLevel.iterations,
      argon2PCost: _securityLevel.parallelism,
      retainFek: true,
      storeExtension: true,
      originalExtension: p.extension(_selectedName ?? _selectedPath!),
    );

    _clearRetainedFek();
    setState(() {
      _busy = true;
      _progress = 0;
      _lastOutputPath = null;
      _lastKeyFilePath = null;
      _statusText = '正在派生密钥并流式加密...';
      _statusKind = StatusKind.info;
    });

    final handle = CryptoIsolateRunner.runEncrypt(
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
      final modeLabel = result.keyCount == 1
          ? '单密钥模式'
          : result.keyMode == KeyMode.and
              ? '多密钥 · 全部必填 (AND · ${result.keyCount}把)'
              : '多密钥 · 任一可解 (OR · ${result.keyCount}把)';
      final padLabel = result.isPadded ? ' · 已随机填充体积' : '';
      setState(() {
        _busy = false;
        _progress = 1.0;
        _lastOutputPath = result.outputPath;
        _lastEncryptResult = result;
        _statusKind = StatusKind.success;
        _statusText =
            '加密成功！输出文件：${p.basename(result.outputPath)}（${formatBytes(result.outputBytes)}）\n'
            '模式：$modeLabel$padLabel · 原后缀已加密保留，解密后自动还原';
        if (_namingMode != _NamingMode.manual) {
          _regenerateName();
        }
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _statusKind = StatusKind.error;
        _statusText = '加密未完成：$err';
      });
    } finally {
      _taskHandle = null;
    }
  }

  Future<void> _shareFile(String path, BuildContext btnContext) async {
    await SharePlus.instance.share(
      ShareParams(
        files: [XFile(path)],
        text: p.basename(path),
        sharePositionOrigin: shareOriginFromContext(btnContext),
      ),
    );
  }

  Future<void> _exportKeyFileDialog() async {
    final res = _lastEncryptResult;
    if (res == null || res.retainedFek == null || res.headerMac == null || res.fileSalt == null) {
      _showToast('请先完成文件加密后再导出密钥文件');
      return;
    }

    final baseName = p.basename(res.outputPath);
    final defaultStem =
        '${baseName.toLowerCase().endsWith('.codog') ? p.basenameWithoutExtension(baseName) : baseName}_key';
    final nameCtrl = TextEditingController(text: defaultStem);
    var hideExt = false;

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlgState) => AlertDialog(
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
          title: const Text('导出加密密钥文件', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  '密钥文件已加密并绑定当前密文，导出与解密均无需口令；建议与密文分渠道发送。',
                  style: TextStyle(color: CodogColors.textMuted, fontSize: 12.5, height: 1.4),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: nameCtrl,
                  decoration: InputDecoration(
                    labelText: '密钥文件名（${hideExt ? "无后缀" : ".codogkey"}）',
                  ),
                ),
                const SizedBox(height: 6),
                SwitchListTile.adaptive(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('隐藏后缀', style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600)),
                  value: hideExt,
                  activeThumbColor: CodogColors.primary,
                  onChanged: (v) => setDlgState(() => hideExt = v),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('导出'),
            ),
          ],
        ),
      ),
    );

    final stem = nameCtrl.text.trim().isEmpty ? defaultStem : nameCtrl.text.trim();
    nameCtrl.dispose();

    if (confirmed != true) return;

    setState(() => _exportingKey = true);
    try {
      final docsDir = await getApplicationDocumentsDirectory();
      final outDir = Directory(p.join(docsDir.path, 'codog_output'));
      await outDir.create(recursive: true);
      final outPath = await resolveUniqueOutputPath(
        outDir.path,
        stem,
        extension: hideExt ? '' : 'codogkey',
      );
      final saved = await CryptoIsolateRunner.runExportKeyFile(
        outputPath: outPath,
        fek: res.retainedFek!,
        targetHeaderMac: res.headerMac!,
        targetFileSalt: res.fileSalt!,
      );
      if (!mounted) return;
      setState(() {
        _lastKeyFilePath = saved;
      });
      _showToast('密钥文件已生成：${p.basename(saved)}');
    } catch (err) {
      if (!mounted) return;
      _showToast('导出失败：$err');
    } finally {
      if (mounted) setState(() => _exportingKey = false);
    }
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
    return CodogResponsiveListView(
      children: [
        // Card 1: File
        CodogCard(
          title: '1. 选择待加密文件',
          child: CodogFilePickerBox(
            placeholder: '点击选择要加密的任意文件',
            fileName: _selectedName,
            fileSize: _selectedSize,
            onTap: _busy ? () {} : _pickFile,
          ),
        ),
        const SizedBox(height: 14),

        // Card 2: Single / Multi-key
        CodogCard(
          title: '2. 密钥与解密模式',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              CodogSegmentedControl<_KeyScope>(
                options: const [
                  CodogSegmentOption(_KeyScope.single, '单密钥模式'),
                  CodogSegmentOption(_KeyScope.multi, '多密钥模式'),
                ],
                value: _keyScope,
                onChanged: _switchKeyScope,
              ),
              const SizedBox(height: 12),
              if (_keyScope == _KeyScope.single) ...[
                CodogKeyField(
                  label: '主密钥',
                  controller: _singleKeyCtrl,
                ),
              ] else ...[
                CodogSubCard(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      CodogSegmentedControl<KeyMode>(
                        options: const [
                          CodogSegmentOption(KeyMode.or, '任一密钥可解 (OR)'),
                          CodogSegmentOption(KeyMode.and, '全部密钥必填 (AND)'),
                        ],
                        value: _multiRule,
                        onChanged: (m) => setState(() => _multiRule = m),
                      ),
                      const SizedBox(height: 12),
                      for (var i = 0; i < _multiKeyCtrls.length; i++) ...[
                        CodogKeyField(
                          label: '密钥 ${i + 1}',
                          controller: _multiKeyCtrls[i],
                          removable: _multiKeyCtrls.length > 2,
                          onRemove: () => _removeMultiKey(i),
                        ),
                        const SizedBox(height: 10),
                      ],
                      OutlinedButton.icon(
                        onPressed: _addMultiKey,
                        icon: const Icon(Icons.add_rounded, size: 18),
                        label: const Text('添加一把密钥'),
                      ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 14),

        // Card 3: Output Naming & Security
        CodogCard(
          title: '3. 输出命名、隐藏后缀与安全选项',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                title: const Text('隐藏后缀', style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600)),
                value: _hideExtension,
                activeThumbColor: CodogColors.primary,
                onChanged: (v) => setState(() => _hideExtension = v),
              ),
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                title: const Text('随机体积填充', style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600)),
                value: _enablePadding,
                activeThumbColor: CodogColors.primary,
                onChanged: (v) => setState(() => _enablePadding = v),
              ),
              const SizedBox(height: 6),
              const Text('Argon2id 安全等级', style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600, color: CodogColors.textMuted)),
              const SizedBox(height: 6),
              DropdownButtonFormField<SecurityLevel>(
                initialValue: _securityLevel,
                decoration: const InputDecoration(),
                items: SecurityLevel.values
                    .map((lvl) => DropdownMenuItem(value: lvl, child: Text(lvl.label, style: const TextStyle(fontSize: 13))))
                    .toList(),
                onChanged: (v) {
                  if (v != null) setState(() => _securityLevel = v);
                },
              ),
              const SizedBox(height: 14),
              CodogSegmentedControl<_NamingMode>(
                options: const [
                  CodogSegmentOption(_NamingMode.dictionary, '字典命名'),
                  CodogSegmentOption(_NamingMode.random, '随机字符串'),
                  CodogSegmentOption(_NamingMode.manual, '手动输入'),
                ],
                value: _namingMode,
                onChanged: (mode) {
                  setState(() {
                    _namingMode = mode;
                    if (mode != _NamingMode.manual) _regenerateName();
                  });
                },
              ),
              const SizedBox(height: 10),
              if (_namingMode == _NamingMode.dictionary)
                CodogSubCard(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      if (_dictionaries.isNotEmpty)
                        DropdownButtonFormField<int>(
                          key: ValueKey('dict_${_dictionaries.length}_$_selectedDictIndex'),
                          initialValue: _selectedDictIndex.clamp(0, _dictionaries.length - 1),
                          decoration: const InputDecoration(labelText: '选择词库'),
                          items: List.generate(_dictionaries.length, (i) {
                            final d = _dictionaries[i];
                            final tag = d.isBuiltin ? '内置' : '自定义';
                            return DropdownMenuItem(
                              value: i,
                              child: Text('${d.name} [$tag]', style: const TextStyle(fontSize: 13)),
                            );
                          }),
                          onChanged: (v) {
                            if (v == null) return;
                            setState(() {
                              _selectedDictIndex = v;
                              _regenerateName();
                            });
                          },
                        ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          FilterChip(
                            label: const Text('附加数字'),
                            selected: _dictWithDigits,
                            selectedColor: CodogColors.softAccentBg,
                            checkmarkColor: CodogColors.primaryDark,
                            onSelected: _onToggleDigits,
                          ),
                          OutlinedButton(
                            onPressed: _regenerateName,
                            child: const Text('随机组合'),
                          ),
                          OutlinedButton(
                            onPressed: _openWordPicker,
                            child: const Text('从词库点选...'),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              if (_namingMode == _NamingMode.random)
                CodogSubCard(
                  child: Row(
                    children: [
                      Text('长度: $_randomLen', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                      Expanded(
                        child: Slider(
                          value: _randomLen.toDouble(),
                          min: 6,
                          max: 24,
                          divisions: 18,
                          activeColor: CodogColors.primary,
                          onChanged: (v) => setState(() {
                            _randomLen = v.round();
                            _regenerateName();
                          }),
                        ),
                      ),
                      OutlinedButton(
                        onPressed: _regenerateName,
                        child: const Text('换一个'),
                      ),
                    ],
                  ),
                ),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _outputNameCtrl,
                      decoration: const InputDecoration(
                        labelText: '输出文件名（不含后缀）',
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                    decoration: BoxDecoration(
                      color: CodogColors.softAccentBg,
                      borderRadius: BorderRadius.circular(11),
                    ),
                    child: Text(
                      _hideExtension ? '已隐藏后缀' : '.codog',
                      style: const TextStyle(
                        color: CodogColors.primaryDark,
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),

        // Actions
        Row(
          children: [
            Expanded(
              child: FilledButton.icon(
                onPressed: _busy ? null : _startEncrypt,
                icon: const Icon(Icons.lock_rounded, size: 19),
                label: const Text('开始加密'),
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
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              Builder(
                builder: (btnCtx) => OutlinedButton.icon(
                  onPressed: () => _shareFile(_lastOutputPath!, btnCtx),
                  icon: const Icon(Icons.ios_share_rounded, size: 18),
                  label: const Text('导出 / 分享密文'),
                ),
              ),
              if (_lastEncryptResult?.retainedFek != null)
                OutlinedButton.icon(
                  onPressed: _exportingKey ? null : _exportKeyFileDialog,
                  icon: const Icon(Icons.vpn_key_rounded, size: 18),
                  label: Text(_exportingKey ? '正在生成密钥文件...' : '导出密钥文件'),
                ),
              if (_lastKeyFilePath != null)
                Builder(
                  builder: (btnCtx) => OutlinedButton.icon(
                    onPressed: () => _shareFile(_lastKeyFilePath!, btnCtx),
                    icon: const Icon(Icons.ios_share_rounded, size: 18),
                    label: Text('分享密钥文件 (${p.basename(_lastKeyFilePath!)})'),
                  ),
                ),
            ],
          ),
        ],
      ],
    );
  }
}

class _WordPickerSheet extends StatefulWidget {
  final DictionaryData dictionary;
  const _WordPickerSheet({required this.dictionary});

  @override
  State<_WordPickerSheet> createState() => _WordPickerSheetState();
}

class _WordPickerSheetState extends State<_WordPickerSheet> {
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final filtered = widget.dictionary.allWords
        .where((w) => _query.isEmpty || w.toLowerCase().contains(_query.toLowerCase()))
        .toList();

    return DraggableScrollableSheet(
      expand: false,
      initialChildSize: 0.65,
      maxChildSize: 0.9,
      builder: (_, scrollCtrl) => Padding(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
        child: Column(
          children: [
            Container(
              width: 40,
              height: 4,
              decoration: BoxDecoration(
                color: const Color(0xFFD0DFEE),
                borderRadius: BorderRadius.circular(2),
              ),
            ),
            const SizedBox(height: 12),
            Text(
              '从「${widget.dictionary.name}」点选词条',
              style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 10),
            TextField(
              onChanged: (v) => setState(() => _query = v.trim()),
              decoration: const InputDecoration(
                prefixIcon: Icon(Icons.search_rounded, size: 19),
                hintText: '搜索词条...',
              ),
            ),
            const SizedBox(height: 10),
            Expanded(
              child: ListView.builder(
                controller: scrollCtrl,
                itemCount: filtered.length,
                itemBuilder: (_, idx) {
                  final word = filtered[idx];
                  return ListTile(
                    dense: true,
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                    title: Text(word, style: const TextStyle(fontWeight: FontWeight.w600)),
                    onTap: () => Navigator.of(context).pop(word),
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}

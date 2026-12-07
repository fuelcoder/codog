import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../../core/crypto/naming.dart';
import '../../core/storage/dict_repository.dart';
import '../../theme/codog_theme.dart';
import '../../widgets/codog_widgets.dart';

class DictionaryPage extends StatefulWidget {
  final DictionaryRepository dictRepo;
  final VoidCallback onChanged;

  const DictionaryPage({
    super.key,
    required this.dictRepo,
    required this.onChanged,
  });

  @override
  State<DictionaryPage> createState() => _DictionaryPageState();
}

class _DictionaryPageState extends State<DictionaryPage> {
  List<DictionaryData> _dictionaries = [];
  int _selectedIdx = 0;
  String _query = '';

  @override
  void initState() {
    super.initState();
    _reload();
  }

  DictionaryData? get _current {
    if (_dictionaries.isEmpty) return null;
    return _dictionaries[_selectedIdx.clamp(0, _dictionaries.length - 1)];
  }

  Future<void> _reload({String? selectId}) async {
    final targetId = selectId ?? _current?.id;
    final list = await widget.dictRepo.listDictionaries();
    if (!mounted) return;
    setState(() {
      _dictionaries = list;
      if (targetId != null) {
        final found = list.indexWhere((d) => d.id == targetId);
        _selectedIdx = found >= 0 ? found : 0;
      } else {
        _selectedIdx = _selectedIdx.clamp(0, list.isEmpty ? 0 : list.length - 1);
      }
    });
  }

  Future<void> _showAddWordDialog() async {
    final d = _current;
    if (d == null) return;
    final ctrl = TextEditingController();
    final word = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
        title: const Text('添加词条', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          onSubmitted: (v) => Navigator.pop(ctx, v.trim()),
          decoration: const InputDecoration(hintText: '输入新词条...'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('取消')),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: const Text('确定'),
          ),
        ],
      ),
    );
    ctrl.dispose();

    if (word == null || word.isEmpty) return;
    try {
      await widget.dictRepo.addWord(d.id, word);
      await _reload(selectId: d.id);
      widget.onChanged();
    } catch (err) {
      if (!mounted) return;
      _showToast('$err');
    }
  }

  Future<void> _removeWord(String word) async {
    final d = _current;
    if (d == null) return;
    try {
      await widget.dictRepo.removeWord(d.id, word);
      await _reload(selectId: d.id);
      widget.onChanged();
    } catch (err) {
      if (!mounted) return;
      _showToast('$err');
    }
  }

  Future<void> _importDict() async {
    final files = await FilePicker.pickFiles(
      type: FileType.custom,
      allowedExtensions: const ['txt', 'json'],
    );
    if (files.isEmpty || files.first.path == null) return;
    try {
      final created = await widget.dictRepo.importDictionaryFile(files.first.path!);
      await _reload(selectId: created.id);
      widget.onChanged();
      if (!mounted) return;
      _showToast('已导入「${created.name}」（${created.allWords.length} 词）');
    } catch (err) {
      if (!mounted) return;
      _showToast('导入失败：$err');
    }
  }

  Future<void> _createDict() async {
    final nameCtrl = TextEditingController();
    final wordsCtrl = TextEditingController();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
        title: const Text('新建自定义词库'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: nameCtrl,
                decoration: const InputDecoration(labelText: '词库名称'),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: wordsCtrl,
                maxLines: 6,
                decoration: const InputDecoration(
                  labelText: '词条列表（每行一个词）',
                  alignLabelWithHint: true,
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('保存')),
        ],
      ),
    );
    if (confirmed != true) {
      nameCtrl.dispose();
      wordsCtrl.dispose();
      return;
    }
    final name = nameCtrl.text.trim();
    final words = wordsCtrl.text
        .split('\n')
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList();
    nameCtrl.dispose();
    wordsCtrl.dispose();

    if (name.isEmpty || words.isEmpty) {
      _showToast('请输入词库名称并至少填写 1 个词条');
      return;
    }
    try {
      final created = await widget.dictRepo.saveCustomDictionary(name: name, words: words);
      await _reload(selectId: created.id);
      widget.onChanged();
      if (!mounted) return;
      _showToast('已创建「${created.name}」');
    } catch (err) {
      if (!mounted) return;
      _showToast('创建失败：$err');
    }
  }

  Future<void> _deleteCurrent() async {
    final d = _current;
    if (d == null) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
        title: const Text('确认删除', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
        content: Text('确定删除词库「${d.name}」吗？'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: CodogColors.errorText),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('删除'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    final ok = await widget.dictRepo.deleteDictionary(d.id);
    if (ok) {
      await _reload();
      widget.onChanged();
      if (!mounted) return;
      _showToast('已删除「${d.name}」');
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
    final current = _current;
    final words = current == null
        ? const <String>[]
        : current.allWords
            .where((w) => _query.isEmpty || w.toLowerCase().contains(_query.toLowerCase()))
            .toList();

    return CodogResponsiveListView(
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            FilledButton.icon(
              onPressed: _importDict,
              icon: const Icon(Icons.upload_file_rounded, size: 18),
              label: const Text('导入词库 (.txt / .json)'),
            ),
            OutlinedButton.icon(
              onPressed: _createDict,
              icon: const Icon(Icons.add_rounded, size: 18),
              label: const Text('新建词库'),
            ),
            if (current != null)
              OutlinedButton.icon(
                style: OutlinedButton.styleFrom(
                  foregroundColor: CodogColors.errorText,
                  backgroundColor: CodogColors.errorBg,
                  side: const BorderSide(color: CodogColors.errorBorder),
                ),
                onPressed: _deleteCurrent,
                icon: const Icon(Icons.delete_outline_rounded, size: 18),
                label: const Text('删除当前'),
              ),
          ],
        ),
        const SizedBox(height: 14),
        CodogCard(
          title: '可用词库',
          child: _dictionaries.isEmpty
              ? const Text(
                  '暂无词库，可点击上方导入或新建',
                  style: TextStyle(color: CodogColors.textMuted, fontSize: 12.5),
                )
              : Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: List.generate(_dictionaries.length, (i) {
                    final d = _dictionaries[i];
                    final selected = i == _selectedIdx;
                    return ChoiceChip(
                      label: Text('${d.name} (${d.allWords.length})'),
                      selected: selected,
                      selectedColor: CodogColors.softAccentBg,
                      labelStyle: TextStyle(
                        color: selected ? CodogColors.primaryDark : CodogColors.textBody,
                        fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                      ),
                      onSelected: (_) => setState(() {
                        _selectedIdx = i;
                      }),
                    );
                  }),
                ),
        ),
        const SizedBox(height: 14),
        if (current != null)
          CodogCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        '${current.name}（${current.allWords.length} 词）',
                        style: const TextStyle(
                          color: CodogColors.textBody,
                          fontSize: 15,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    Tooltip(
                      message: '添加词条',
                      child: InkWell(
                        onTap: _showAddWordDialog,
                        borderRadius: BorderRadius.circular(11),
                        child: Container(
                          width: 34,
                          height: 34,
                          decoration: BoxDecoration(
                            color: CodogColors.softAccentBg,
                            borderRadius: BorderRadius.circular(11),
                            border: Border.all(color: CodogColors.softAccentBorder),
                          ),
                          child: const Icon(
                            Icons.add_rounded,
                            size: 20,
                            color: CodogColors.primaryDark,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                TextField(
                  onChanged: (v) => setState(() => _query = v.trim()),
                  decoration: const InputDecoration(
                    prefixIcon: Icon(Icons.search_rounded, size: 19),
                    hintText: '筛选词条...',
                  ),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: words.map((w) {
                    return InputChip(
                      label: Text(w, style: const TextStyle(fontSize: 12.5)),
                      backgroundColor: CodogColors.subCard,
                      side: const BorderSide(color: CodogColors.subCardBorder),
                      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(11)),
                      deleteIcon: const Icon(
                        Icons.close_rounded,
                        size: 15,
                        color: CodogColors.textMuted,
                      ),
                      deleteButtonTooltipMessage: '删除词条',
                      onDeleted: () => _removeWord(w),
                    );
                  }).toList(),
                ),
              ],
            ),
          ),
      ],
    );
  }
}

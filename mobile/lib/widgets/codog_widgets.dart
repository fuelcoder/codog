import 'package:flutter/material.dart';

import '../core/crypto/naming.dart';
import '../theme/codog_theme.dart';

/// Computes a safe popover anchor rect for iPadOS UIActivityViewController.
Rect shareOriginFromContext(BuildContext context) {
  final box = context.findRenderObject() as RenderBox?;
  if (box != null && box.hasSize && box.size.width > 0 && box.size.height > 0) {
    return box.localToGlobal(Offset.zero) & box.size;
  }
  final size = MediaQuery.maybeSizeOf(context);
  if (size != null && size.width > 0 && size.height > 0) {
    return Rect.fromCenter(
      center: Offset(size.width / 2, size.height / 2),
      width: 1,
      height: 1,
    );
  }
  return const Rect.fromLTWH(0, 0, 1, 1);
}

/// Full-width scrollable body that centers cards cleanly on iPad / tablets.
class CodogResponsiveListView extends StatelessWidget {
  final List<Widget> children;
  final EdgeInsetsGeometry padding;
  final double maxWidth;

  const CodogResponsiveListView({
    super.key,
    required this.children,
    this.padding = const EdgeInsets.fromLTRB(16, 16, 16, 28),
    this.maxWidth = 720,
  });

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      padding: padding,
      child: Center(
        child: ConstrainedBox(
          constraints: BoxConstraints(maxWidth: maxWidth),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: children,
          ),
        ),
      ),
    );
  }
}

class CodogMascotAvatar extends StatelessWidget {
  final double size;
  const CodogMascotAvatar({super.key, this.size = 40});

  @override
  Widget build(BuildContext context) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: const Color(0xFFD7ECFA),
        borderRadius: BorderRadius.circular(size * 0.28),
        border: Border.all(color: Colors.white, width: 2),
        boxShadow: const [
          BoxShadow(
            color: Color(0x182E6298),
            blurRadius: 10,
            offset: Offset(0, 3),
          ),
        ],
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(size * 0.24),
        child: Image.asset(
          'assets/codog_icon.png',
          fit: BoxFit.cover,
          errorBuilder: (_, __, ___) => const Icon(
            Icons.pets_rounded,
            color: CodogColors.primary,
          ),
        ),
      ),
    );
  }
}

class CodogCard extends StatelessWidget {
  final String? title;
  final Widget child;
  final EdgeInsetsGeometry padding;

  const CodogCard({
    super.key,
    this.title,
    required this.child,
    this.padding = const EdgeInsets.all(18),
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: padding,
      decoration: BoxDecoration(
        color: CodogColors.card,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: CodogColors.cardBorder),
        boxShadow: const [
          BoxShadow(
            color: Color(0x162E6298),
            blurRadius: 20,
            offset: Offset(0, 6),
          ),
        ],
      ),
      child: Material(
        type: MaterialType.transparency,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (title != null) ...[
              Text(
                title!,
                style: const TextStyle(
                  color: CodogColors.textBody,
                  fontSize: 15,
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 12),
            ],
            child,
          ],
        ),
      ),
    );
  }
}

class CodogSubCard extends StatelessWidget {
  final Widget child;
  final EdgeInsetsGeometry padding;

  const CodogSubCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(14),
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: padding,
      decoration: BoxDecoration(
        color: CodogColors.subCard,
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: CodogColors.subCardBorder),
      ),
      child: child,
    );
  }
}

class CodogSegmentOption<T> {
  final T value;
  final String label;
  const CodogSegmentOption(this.value, this.label);
}

class CodogSegmentedControl<T> extends StatelessWidget {
  final List<CodogSegmentOption<T>> options;
  final T value;
  final ValueChanged<T> onChanged;

  const CodogSegmentedControl({
    super.key,
    required this.options,
    required this.value,
    required this.onChanged,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(4),
      decoration: BoxDecoration(
        color: CodogColors.segmentTray,
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: const Color(0xFFD9E8F7)),
      ),
      child: Row(
        children: options.map((opt) {
          final selected = opt.value == value;
          return Expanded(
            child: GestureDetector(
              onTap: () {
                if (!selected) onChanged(opt.value);
              },
              child: AnimatedContainer(
                duration: const Duration(milliseconds: 180),
                curve: Curves.easeOutCubic,
                padding: const EdgeInsets.symmetric(vertical: 9, horizontal: 8),
                decoration: BoxDecoration(
                  color: selected ? Colors.white : Colors.transparent,
                  borderRadius: BorderRadius.circular(11),
                  border: selected
                      ? Border.all(color: const Color(0xFFCFE2F6))
                      : Border.all(color: Colors.transparent),
                  boxShadow: selected
                      ? const [
                          BoxShadow(
                            color: Color(0x122E6298),
                            blurRadius: 8,
                            offset: Offset(0, 2),
                          ),
                        ]
                      : null,
                ),
                alignment: Alignment.center,
                child: Text(
                  opt.label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: selected ? FontWeight.w700 : FontWeight.w600,
                    color: selected ? CodogColors.primaryDark : const Color(0xFF5C738A),
                  ),
                ),
              ),
            ),
          );
        }).toList(),
      ),
    );
  }
}

class CodogFilePickerBox extends StatelessWidget {
  final String placeholder;
  final String? fileName;
  final int? fileSize;
  final VoidCallback onTap;

  const CodogFilePickerBox({
    super.key,
    required this.placeholder,
    required this.onTap,
    this.fileName,
    this.fileSize,
  });

  @override
  Widget build(BuildContext context) {
    final hasFile = fileName != null;
    return Material(
      color: const Color(0xFFF6FAFF),
      borderRadius: BorderRadius.circular(16),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(16),
        child: Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(16),
            border: Border.all(
              color: hasFile ? CodogColors.primary : const Color(0xFF9AC6F5),
              width: 1.6,
            ),
          ),
          child: Column(
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 5),
                decoration: BoxDecoration(
                  color: const Color(0xFFE3F0FD),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  hasFile && fileSize != null
                      ? '已选文件 · ${formatBytes(fileSize!)}'
                      : '点击选择文件',
                  style: const TextStyle(
                    color: CodogColors.primaryDark,
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              const SizedBox(height: 8),
              Text(
                fileName ?? placeholder,
                textAlign: TextAlign.center,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  color: CodogColors.textPrimary,
                  fontSize: 14.5,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class CodogKeyField extends StatefulWidget {
  final String label;
  final TextEditingController controller;
  final bool showStrength;
  final bool showGenerator;
  final bool removable;
  final VoidCallback? onRemove;
  final VoidCallback? onChanged;

  const CodogKeyField({
    super.key,
    required this.label,
    required this.controller,
    this.showStrength = true,
    this.showGenerator = true,
    this.removable = false,
    this.onRemove,
    this.onChanged,
  });

  @override
  State<CodogKeyField> createState() => _CodogKeyFieldState();
}

class _CodogKeyFieldState extends State<CodogKeyField> {
  bool _obscure = true;

  @override
  Widget build(BuildContext context) {
    final strength = evaluateKeyStrength(widget.controller.text);
    final strengthColors = <int, (Color bg, Color fg)>{
      0: (const Color(0xFFF1F6FB), const Color(0xFF8EA2B6)),
      1: (const Color(0xFFFEF2F2), const Color(0xFFDC2626)),
      2: (const Color(0xFFFFFBEB), const Color(0xFFD97706)),
      3: (const Color(0xFFF0FDF4), const Color(0xFF16A34A)),
      4: (const Color(0xFFECFDF5), const Color(0xFF059669)),
    };
    final (sBg, sFg) = strengthColors[strength.score]!;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Text(
              widget.label,
              style: const TextStyle(
                color: CodogColors.textMuted,
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
              ),
            ),
            const Spacer(),
            if (widget.showStrength)
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                decoration: BoxDecoration(
                  color: sBg,
                  borderRadius: BorderRadius.circular(9),
                ),
                child: Text(
                  strength.label,
                  style: TextStyle(
                    color: sFg,
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
          ],
        ),
        const SizedBox(height: 6),
        Row(
          children: [
            Expanded(
              child: TextField(
                controller: widget.controller,
                obscureText: _obscure,
                onChanged: (_) {
                  setState(() {});
                  widget.onChanged?.call();
                },
                decoration: InputDecoration(
                  hintText: '输入密钥（支持中英文、数字与符号）',
                  suffixIcon: IconButton(
                    tooltip: _obscure ? '显示密钥' : '隐藏密钥',
                    icon: Icon(
                      _obscure ? Icons.visibility_outlined : Icons.visibility_off_outlined,
                      size: 19,
                      color: CodogColors.textMuted,
                    ),
                    onPressed: () => setState(() => _obscure = !_obscure),
                  ),
                ),
              ),
            ),
            if (widget.showGenerator) ...[
              const SizedBox(width: 6),
              SizedBox(
                height: 44,
                child: OutlinedButton(
                  style: OutlinedButton.styleFrom(
                    padding: const EdgeInsets.symmetric(horizontal: 11),
                  ),
                  onPressed: () {
                    widget.controller.text = generateRandomKey(length: 20);
                    setState(() => _obscure = false);
                    widget.onChanged?.call();
                  },
                  child: const Text('随机'),
                ),
              ),
            ],
            if (widget.removable && widget.onRemove != null) ...[
              const SizedBox(width: 4),
              IconButton(
                tooltip: '移除此密钥',
                onPressed: widget.onRemove,
                icon: const Icon(Icons.close_rounded, size: 19, color: CodogColors.textMuted),
              ),
            ],
          ],
        ),
      ],
    );
  }
}

enum StatusKind { info, success, error }

class CodogStatusBanner extends StatelessWidget {
  final String text;
  final StatusKind kind;

  const CodogStatusBanner({
    super.key,
    required this.text,
    required this.kind,
  });

  @override
  Widget build(BuildContext context) {
    final (bg, border, fg) = switch (kind) {
      StatusKind.info => (CodogColors.infoBg, CodogColors.infoBorder, CodogColors.infoText),
      StatusKind.success => (
          CodogColors.successBg,
          CodogColors.successBorder,
          CodogColors.successText
        ),
      StatusKind.error => (CodogColors.errorBg, CodogColors.errorBorder, CodogColors.errorText),
    };

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(13),
        border: Border.all(color: border),
      ),
      child: Text(
        text,
        style: TextStyle(color: fg, fontSize: 12.5, fontWeight: FontWeight.w600, height: 1.45),
      ),
    );
  }
}

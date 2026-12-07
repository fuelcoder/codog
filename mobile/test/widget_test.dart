import 'package:codog_mobile/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('CodogApp renders clean title and encrypt/decrypt/dictionary tabs', (tester) async {
    tester.view.physicalSize = const Size(1080, 2200);
    tester.view.devicePixelRatio = 2.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(const CodogApp());
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
    await tester.pumpAndSettle();

    // Clean top bar title is strictly 'codog' without extra subtitle clutter
    expect(find.text('codog'), findsOneWidget);
    expect(find.text('CDG1 零元数据 · 全平台互通'), findsNothing);
    expect(find.text('单密钥模式'), findsOneWidget);
    expect(find.text('多密钥模式'), findsOneWidget);

    // Switch to Multi-Key mode and verify OR / AND sub-options appear
    await tester.tap(find.text('多密钥模式'));
    await tester.pumpAndSettle();
    expect(find.text('任一密钥可解 (OR)'), findsOneWidget);
    expect(find.text('全部密钥必填 (AND)'), findsOneWidget);

    // Switch to Decrypt tab and verify passphrase / key file toggle
    await tester.tap(find.text('解密'));
    await tester.pumpAndSettle();
    expect(find.text('1. 选择待解密文件'), findsOneWidget);
    expect(find.text('输入密钥'), findsOneWidget);
    expect(find.text('密钥文件'), findsOneWidget);

    await tester.tap(find.text('密钥文件'));
    await tester.pumpAndSettle();
    expect(find.text('选择密钥文件'), findsOneWidget);
    expect(find.text('保护口令'), findsNothing);

    // Switch to Dictionary tab and verify '+' add button & no verbose description
    await tester.tap(find.text('词库'));
    await tester.pumpAndSettle();
    expect(find.text('可用词库'), findsOneWidget);
    expect(find.byTooltip('添加词条'), findsOneWidget);
    expect(find.textContaining('模拟常见系统缓存'), findsNothing);
  });

  testWidgets('CodogApp centers cards cleanly on iPad landscape viewport', (tester) async {
    // 11-inch iPad landscape (1194 x 834 logical px)
    tester.view.physicalSize = const Size(2388, 1668);
    tester.view.devicePixelRatio = 2.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(const CodogApp());
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
    await tester.pumpAndSettle();

    // First CodogCard should be constrained to <= 720 logical px width on iPad
    final cardRect = tester.getRect(find.text('1. 选择待加密文件'));
    expect(cardRect.width, lessThanOrEqualTo(720));
    expect(cardRect.left, greaterThan(100));
  });
}

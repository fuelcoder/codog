import 'package:flutter/material.dart';

import 'core/storage/dict_repository.dart';
import 'features/decrypt/decrypt_page.dart';
import 'features/dictionary/dictionary_page.dart';
import 'features/encrypt/encrypt_page.dart';
import 'theme/codog_theme.dart';
import 'widgets/codog_widgets.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const CodogApp());
}

class CodogApp extends StatelessWidget {
  const CodogApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'codog',
      debugShowCheckedModeBanner: false,
      theme: buildCodogTheme(),
      home: const CodogHomeShell(),
    );
  }
}

class CodogHomeShell extends StatefulWidget {
  const CodogHomeShell({super.key});

  @override
  State<CodogHomeShell> createState() => _CodogHomeShellState();
}

class _CodogHomeShellState extends State<CodogHomeShell> {
  final DictionaryRepository _dictRepo = DictionaryRepository();
  int _tabIndex = 0;
  int _dictVersion = 0;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        toolbarHeight: 62,
        title: const Row(
          children: [
            CodogMascotAvatar(size: 38),
            SizedBox(width: 12),
            Text(
              'codog',
              style: TextStyle(
                fontSize: 20,
                fontWeight: FontWeight.w800,
                color: CodogColors.textPrimary,
                letterSpacing: 0.3,
              ),
            ),
          ],
        ),
      ),
      body: IndexedStack(
        index: _tabIndex,
        children: [
          EncryptPage(dictRepo: _dictRepo, dictVersion: _dictVersion),
          const DecryptPage(),
          DictionaryPage(
            dictRepo: _dictRepo,
            onChanged: () => setState(() => _dictVersion++),
          ),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex,
        onDestinationSelected: (i) => setState(() => _tabIndex = i),
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.lock_outline_rounded),
            selectedIcon: Icon(Icons.lock_rounded),
            label: '加密',
          ),
          NavigationDestination(
            icon: Icon(Icons.lock_open_outlined),
            selectedIcon: Icon(Icons.lock_open_rounded),
            label: '解密',
          ),
          NavigationDestination(
            icon: Icon(Icons.menu_book_outlined),
            selectedIcon: Icon(Icons.menu_book_rounded),
            label: '词库',
          ),
        ],
      ),
    );
  }
}

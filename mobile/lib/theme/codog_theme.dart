import 'package:flutter/material.dart';

class CodogColors {
  static const Color canvas = Color(0xFFEEF6FD);
  static const Color sidebar = Color(0xFFF9FCFF);
  static const Color card = Color(0xFFFFFFFF);
  static const Color cardBorder = Color(0xFFDFECF8);
  static const Color subCard = Color(0xFFF4F9FE);
  static const Color subCardBorder = Color(0xFFDAEAF9);
  static const Color segmentTray = Color(0xFFEAF3FC);
  static const Color primary = Color(0xFF3B8CEB);
  static const Color primaryDark = Color(0xFF2572D8);
  static const Color softAccentBg = Color(0xFFEAF4FF);
  static const Color softAccentBorder = Color(0xFFC6DFFA);
  static const Color inputFill = Color(0xFFF7FBFF);
  static const Color inputBorder = Color(0xFFD7E6F5);
  static const Color textPrimary = Color(0xFF1B2D42);
  static const Color textBody = Color(0xFF24384E);
  static const Color textMuted = Color(0xFF6B8299);
  static const Color successBg = Color(0xFFECFDF5);
  static const Color successBorder = Color(0xFFBCEFD9);
  static const Color successText = Color(0xFF047857);
  static const Color errorBg = Color(0xFFFEF2F2);
  static const Color errorBorder = Color(0xFFFECACA);
  static const Color errorText = Color(0xFFB91C1C);
  static const Color infoBg = Color(0xFFEBF4FF);
  static const Color infoBorder = Color(0xFFCDE2FB);
  static const Color infoText = Color(0xFF2167C5);
}

ThemeData buildCodogTheme() {
  final base = ThemeData(
    useMaterial3: true,
    brightness: Brightness.light,
    scaffoldBackgroundColor: CodogColors.canvas,
    colorScheme: ColorScheme.fromSeed(
      seedColor: CodogColors.primary,
      primary: CodogColors.primary,
      surface: CodogColors.card,
    ),
  );

  return base.copyWith(
    appBarTheme: const AppBarTheme(
      backgroundColor: CodogColors.sidebar,
      foregroundColor: CodogColors.textPrimary,
      elevation: 0,
      scrolledUnderElevation: 0.5,
      centerTitle: false,
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: CodogColors.inputFill,
      isDense: true,
      contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      hintStyle: const TextStyle(color: CodogColors.textMuted, fontSize: 13),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(13),
        borderSide: const BorderSide(color: CodogColors.inputBorder, width: 1.4),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(13),
        borderSide: const BorderSide(color: CodogColors.primary, width: 1.6),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: CodogColors.primary,
        foregroundColor: Colors.white,
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
        textStyle: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: CodogColors.primaryDark,
        backgroundColor: CodogColors.softAccentBg,
        side: const BorderSide(color: CodogColors.softAccentBorder),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
        textStyle: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
      ),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: CodogColors.sidebar,
      indicatorColor: CodogColors.softAccentBg,
      labelTextStyle: WidgetStateProperty.resolveWith((states) {
        final selected = states.contains(WidgetState.selected);
        return TextStyle(
          fontSize: 12,
          fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
          color: selected ? CodogColors.primaryDark : CodogColors.textMuted,
        );
      }),
      iconTheme: WidgetStateProperty.resolveWith((states) {
        final selected = states.contains(WidgetState.selected);
        return IconThemeData(
          color: selected ? CodogColors.primaryDark : CodogColors.textMuted,
        );
      }),
    ),
  );
}

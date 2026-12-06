# codog

全平台（**Windows / macOS / Android / iOS**）零元数据流式文件加解密工具，任意一端加密的密文均可在另外三端 100% 无损解密。

- **桌面端（Windows `.exe` / macOS `.app`）**：Python 3.12 (`uv`) + PySide6 (Qt 6) + `cryptography` + PyInstaller
- **移动端（Android `.apk` / iOS `.ipa`）**：Flutter + Dart (`cryptography` + `Isolate` 后台流式引擎)

## 核心特性

- **单密钥 / 多密钥双架构**：
  - **单密钥模式**：1 个主密钥简洁加解密；
  - **多密钥模式**：支持 **任一密钥可解 (OR)**（1..32 把）与 **全部密钥必填 (AND)**（2..32 把，顺序无关）。
- **隐藏后缀（默认开启）**：输出无扩展名文件；解密端直接读取 `CDG1` 魔数头自动识别。
- **极致匿名（零原始元数据）**：密文完全不存储原始文件名与后缀，解密时由解密方指定输出后缀。
- **灵活命名与词库**：支持 CSPRNG 随机名、内置「日常文档伪装词库」（支持附加数字保留与点选词条）、自定义 `.txt`/`.json` 词库导入与手动输入。
- **现代密码学**：Argon2id（32 / 64 / 128 MiB 三档可选）+ HKDF-SHA256 + 64 KiB 流式 ChaCha20-Poly1305 AEAD + Header HMAC-SHA256 + 可选随机体积填充。

---

## 一、桌面端运行与打包（Windows / macOS）

```bash
cd desktop
uv sync --python 3.12 --extra dev
uv run codog          # 启动桌面应用
uv run pytest -v      # 运行测试
```

- **打包 macOS `.app`**：`./desktop/packaging/build_mac.sh`（产物 `desktop/dist/codog.app`）
- **打包 Windows `.exe`**：`.\desktop\packaging\build_win.ps1`（产物 `desktop\dist\codog.exe`）

---

## 二、移动端安装、测试与打包（Android / iOS）

### 1. 安装 Flutter SDK（macOS）
```bash
brew install --cask flutter
flutter doctor
```

### 2. 一键初始化原生壳、生成小狗应用图标并跑通全套测试
```bash
./mobile/scripts/setup_mobile.sh
```
该脚本会自动完成：
1. 生成 `mobile/android/` 与 `mobile/ios/` 原生工程；
2. 安装 Flutter 依赖并将 `shared/assets/codog_icon.png` 自动切分为全尺寸 Android/iOS 桌面图标；
3. 运行 `flutter test`，自动验证 **Python 生成的 `spec/test_vectors/vectors.json` 在 Flutter/Dart 中 100% 字节级互通解密**。

### 3. 在真机 / 模拟器上测试
- **iOS 模拟器**：先执行 `open -a Simulator`，再运行 `cd mobile && flutter run`
- **Android 模拟器 / 真机**：打开 Android Studio 模拟器或 USB 调试连接手机，运行 `cd mobile && flutter run`
- **打包 Android 安装包 APK**：`cd mobile && flutter build apk --release`（产物位于 `mobile/build/app/outputs/flutter-apk/app-release.apk`）

---

## 三、项目结构

- `spec/codog-v1.md`：二进制协议规范（桌面端与移动端的唯一真相源）
- `spec/test_vectors/`：Python ↔ Flutter 双向黄金测试向量
- `shared/dictionaries/`：共用内置词库（`disguise.json`）
- `shared/assets/`：共用多平台小狗图标（`.png` / `.icns` / `.ico`）
- `desktop/`：Python PySide6 桌面端及 PyInstaller 打包脚本
- `mobile/`：Flutter Android / iOS 移动端
- `.github/workflows/build.yml`：GitHub Actions 自动测试并构建 macOS `.app`、Windows `.exe` 与 Android `.apk`

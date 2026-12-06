<p align="center">
  <img src="shared/assets/codog_icon.png" width="110" height="110" alt="codog icon" style="border-radius: 26px;" />
</p>

<h1 align="center">codog</h1>

<p align="center">
  全平台（<strong>macOS · Windows · Android · iOS</strong>）零元数据流式文件加解密工具<br />
  任意一端加密的密文，均可在另外三端 100% 字节级无损解密
</p>

---

## 核心特性

- **单密钥 / 多密钥双模式**
  - **单密钥模式**：1 把主密钥简洁加解密；
  - **多密钥模式**：支持 **任一密钥可解 (OR)**（最多 32 把，任意 1 把均可解密）与 **全部密钥必填 (AND)**（2..32 把，顺序无关，需集齐全部密钥才可解密）。
- **默认隐藏后缀 & 极致零元数据匿名**
  - 加密默认输出**无扩展名文件**（可选保留 `.codog` 后缀），解密端通过二进制魔数头 `CDG1` 自动识别，不依赖文件名后缀；
  - 密文头部**完全不保存原始文件名、原始后缀与系统时间**，解密时由解密方自行指定输出文件名与后缀。
- **灵活命名与可编辑词库**
  - 支持 **字典命名**（内置「日常文档伪装词库」，支持点选词条并保留数字后缀、自定义 `.txt`/`.json` 词库导入、以及随时对任意词库单个 `+` 添加 / `×` 删除词条）、**高熵随机字符串**与**手动输入**。
- **现代工业级密码学（`codog v1` 协议）**
  - **Argon2id**（标准 32 MiB / 高强 64 MiB / 极致 128 MiB 三档可选）+ **HKDF-SHA256** + **64 KiB 分块流式 ChaCha20-Poly1305 AEAD** + **Header HMAC-SHA256**；
  - 支持可选**随机尾部体积填充**（掩盖真实文件大小）、实时进度条、随时取消并自动清理临时文件。

---

## 技术架构

| 平台 | 技术栈 | 打包产物 |
| :--- | :--- | :--- |
| **macOS** | Python 3.12 (`uv`) + PySide6 (Qt 6) + `cryptography` | `codog-<ver>-macos-arm64.dmg` / `codog.app` |
| **Windows** | Python 3.12 (`uv`) + PySide6 (Qt 6) + `cryptography` | `codog-v<semver>-windows-x64.exe` |
| **Android** | Flutter + Dart (`cryptography` + `Isolate` 后台流式引擎) | `codog-v<semver>-android.apk` |
| **iOS** | Flutter + Dart (`cryptography` + `Isolate` 后台流式引擎) | `codog-v<semver>-ios-unsigned.ipa` |

> 桌面端与移动端严格遵循同一份 [spec/codog-v1.md](spec/codog-v1.md) 二进制协议规范，并通过 [spec/test_vectors/vectors.json](spec/test_vectors/vectors.json) 黄金测试向量自动校验跨端字节级互通。

---

## 快速开始与开发运行

### 1. 桌面端（Windows / macOS）

```bash
cd desktop
uv sync --python 3.12 --extra dev
uv run codog          # 启动桌面端 GUI
uv run pytest -v      # 运行核心密码学、黄金向量与词库测试
```

### 2. 移动端（Android / iOS）

前置依赖：Flutter SDK（macOS 可通过 `brew install --cask flutter` 安装），Android 需 Android Studio / SDK，iOS 需 Xcode 与 CocoaPods。

```bash
# 安装依赖并运行全部单元测试（含 Python <-> Flutter 黄金向量互通校验）
cd mobile
flutter pub get
flutter test

# 在已连接的 Android / iOS 设备或模拟器上运行
flutter run
```

*(首次在全新环境生成图标或原生工程时，可直接执行 `./mobile/scripts/setup_mobile.sh`。)*

---

## 项目目录结构

```text
codog/
├── VERSION.json                     # 全平台唯一版本号配置
├── scripts/sync_version.py          # 一键同步四端版本号脚本
├── spec/
│   ├── codog-v1.md                  # codog v1 密码学二进制协议规范
│   └── test_vectors/                # Python <-> Flutter 跨语言黄金测试向量
├── shared/
│   ├── assets/                      # 共用小狗图标 (.png / .icns / .ico)
│   └── dictionaries/                # 共用内置词库 (disguise.json)
├── desktop/                         # Python + PySide6 桌面端及 Win/Mac 打包脚本
├── mobile/                          # Flutter Android / iOS 移动端及打包脚本
└── .github/workflows/build.yml      # 四端自动化测试与打包 CI 工作流
```

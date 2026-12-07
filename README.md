<p align="center">
  <img src="shared/assets/codog_icon.png" width="110" height="110" alt="codog icon" style="border-radius: 26px;" />
</p>

<h1 align="center">codog</h1>

<p align="center">
  全平台（<strong>macOS · Windows · Linux · Android · iOS / iPadOS</strong>）流式文件加解密工具<br />
  任意一端加密的密文，均可在其他端 100% 字节级无损解密
</p>

---

## 核心特性

- **单密钥 / 多密钥双模式**
  - **单密钥模式**：1 把主密钥简洁加解密；
  - **多密钥模式**：支持 **任一密钥可解 (OR)**（最多 32 把，任意 1 把均可解密）与 **全部密钥必填 (AND)**（2..32 把，顺序无关，需集齐全部密钥才可解密）。
- **免口令加密密钥文件（`CDGK` v1）**
  - 加密完成后可一键导出固定 116 字节的加密密钥文件（默认 `.codogkey`，可选隐藏后缀）；
  - 解密方既可输入原密钥，也可直接切换「密钥文件」模式（桌面端支持点击或直接拖入密钥文件）免口令一键解密；
  - 密钥文件采用 ChaCha20-Poly1305 AEAD 加密并强绑定对应密文的 `header_mac` 与 `file_salt`（`file_salt` 不存入密钥文件），不含原密码、原文件名或明文；建议将密文与密钥文件分渠道传输。
- **隐藏后缀 & 加密内置原后缀自动还原**
  - 加密默认输出**无扩展名文件**（可选保留 `.codog` 后缀），解密端通过二进制魔数头 `CDG1` 自动识别，不依赖外部文件名后缀；
  - 密文头部**不保存任何明文文件名、明文后缀与系统时间**；仅将原始后缀加密写入 AEAD 正文前端，解密后自动还原原后缀（无需手动指定），同时完全兼容旧版未内置后缀的密文。
- **灵活命名与可编辑词库**
  - 支持 **字典命名**（内置「日常文档伪装词库」，支持点选词条并保留数字后缀、自定义 `.txt`/`.json` 词库导入、以及随时对内置与自定义词库单个 `+` 添加 / `×` 删除词条）、**高熵随机字符串**与**手动输入**。
- **现代工业级密码学（`codog v1` 协议）**
  - **Argon2id**（标准 32 MiB / 高强 64 MiB / 极致 128 MiB 三档可选）+ **HKDF-SHA256** + **64 KiB 分块流式 ChaCha20-Poly1305 AEAD** + **Header HMAC-SHA256**；
  - 支持可选**随机尾部体积填充**（掩盖真实文件大小）、实时进度条、随时取消并自动清理临时文件。

---

## 下载与安装（普通用户）

前往本仓库的 [Releases 页面](https://github.com/fuelcoder/codog/releases) 下载对应平台的最新版本安装包：

### macOS（Apple Silicon / Intel）
- Apple Silicon（M1/M2/M3/M4）芯片下载 `codog-<版本>-macos-arm64.dmg`；
- Intel 芯片 Mac 下载 `codog-<版本>-macos-x64.dmg`。
- 双击打开 `.dmg`，将 `codog.app` 拖入 **Applications（应用程序）** 文件夹。
- **首次打开提示「无法验证开发者」或「已损坏」？**（因未进行付费 Apple 公证，属开源软件正常现象）：
  - 方式一：打开「系统设置 → 隐私与安全性」，在页面底部点击 **「仍要打开」**；
  - 方式二：打开「终端（Terminal）」执行以下命令后即可正常打开：
    ```bash
    xattr -cr /Applications/codog.app
    ```

### Windows（x64 / ARM64 原生支持）
- 普通 Intel / AMD 电脑下载 `codog-<版本>-windows-x64.exe`；
- 骁龙 / Surface 等 ARM64 电脑下载原生 `codog-<版本>-windows-arm64.exe`。
- 单文件绿色免安装，**直接双击即可运行**（无需安装 Python 或其他运行库）。
- 若 Windows Defender SmartScreen 弹出「Windows 已保护你的电脑」提示，点击 **「更多信息」→「仍要运行」** 即可。

### Linux（x64 / ARM64 AppImage）
- x86_64 电脑下载 `codog-<版本>-linux-x64.AppImage`；ARM64 设备（如树莓派 64 位 / ARM 工作站）下载 `codog-<版本>-linux-arm64.AppImage`。
- 赋予可执行权限后直接双击或终端运行：
  ```bash
  chmod +x codog-*-linux-*.AppImage
  ./codog-*-linux-*.AppImage
  ```
- 若在 Ubuntu 24.04 等未预装 FUSE 2 的系统上无法直接启动，可安装 `libfuse2t64`（或直接加参数 `./codog-*-linux-*.AppImage --appimage-extract-and-run` 运行）。

### Android
- 下载 `codog-<版本>-android.apk` 到手机并点击安装。
- 若系统提示「不允许安装未知来源应用」，在提示页开启当前浏览器或文件管理器的安装权限后继续即可。

### iOS / iPadOS
- 下载 `codog-<版本>-ios-unsigned.ipa`（未签名安装包，原生适配 iPhone 及 iPad 横竖屏 / 分屏）。
- 可通过以下任一常见方式自签安装：
  - **TrollStore（巨魔商店）**：直接用巨魔打开 `.ipa` 即可永久安装；
  - **AltStore / SideStore / Sideloadly / 爱思助手** 等工具：导入 `.ipa` 并使用自己的 Apple ID 签名安装（安装后需在「设置 → 通用 → VPN 与设备管理」中信任证书）。

---

## 日常使用指南

### 1. 加密文件
1. 打开 **「加密」** 页面，点击或直接拖入要加密的文件（图片、视频、文档、压缩包等任意格式均可）。
2. 设置加密密钥：
   - **单密钥模式**：输入 1 把主密钥（可点击随机生成高强度密钥）；
   - **多密钥模式**：可选择 **任一密钥可解 (OR)**（任意 1 把密钥即可解开）或 **全部密钥必填 (AND)**（必须集齐全部密钥才可解开，顺序不限）。
3. 确认输出文件名（支持伪装词库 / 随机字符串 / 手动输入），默认开启 **「隐藏后缀」** 隐藏密文类型；**原文件后缀会自动加密保存在密文内部**。
4. 点击 **「开始加密」**。加密完成后：
   - 桌面端可点击 **「在文件管理器中显示」** 查看密文；移动端可点击 **「分享 / 保存密文」**；
   - 如需给对方免输口令解密，可点击 **「导出密钥文件」** 生成加密密钥文件（默认 `.codogkey`，也可勾选隐藏后缀）。

### 2. 解密文件
1. 打开 **「解密」** 页面，点击或拖入待解密的密文文件（有无后缀均可，软件会自动识别）。
2. 选择解密方式：
   - **输入密钥**：按页面提示输入加密时设置的密钥；
   - **密钥文件**：切换到 **「密钥文件」**，点击或直接拖入（桌面端）对应的密钥文件，提示匹配后无需输入口令。
3. 点击 **「开始解密」**，解密完成后会自动还原原文件后缀。
   - *(若解密早期版本生成的旧密文，页面会自动显示手动后缀输入栏，按原格式填写或点选常用后缀即可。)*

> **安全传输提醒**：使用「密钥文件」发给他人时，建议将**密文文件**与**密钥文件**通过不同渠道分开发送（例如网盘发密文、聊天软件发密钥文件），避免两者在同一渠道被同时截获。

### 3. 词库管理
- 在 **「词库 / 字典」** 页面中，可以对内置伪装词库或自定义词库随时点击 `+` 添加词条、`×` 删除词条，也可以导入自己的 `.txt`（每行一个词）或 `.json` 词库文件。

---

## 技术架构

| 平台 | 技术栈 | 打包产物 |
| :--- | :--- | :--- |
| **macOS** | Python 3.12 (`uv`) + PySide6 (Qt 6) + `cryptography` | `codog-<ver>-macos-arm64.dmg` / `codog-<ver>-macos-x64.dmg` |
| **Windows** | Python 3.12 (`uv`) + PySide6 (Qt 6) + `cryptography` | `codog-<ver>-windows-x64.exe` / `codog-<ver>-windows-arm64.exe` |
| **Linux** | Python 3.12 (`uv`) + PySide6 (Qt 6) + `cryptography` | `codog-<ver>-linux-x64.AppImage` / `codog-<ver>-linux-arm64.AppImage` |
| **Android** | Flutter + Dart (`cryptography` + `Isolate` 后台流式引擎) | `codog-<ver>-android.apk` |
| **iOS / iPadOS** | Flutter + Dart（原生支持 iPhone 与 iPad 横竖屏/分屏自适应） | `codog-<ver>-ios-unsigned.ipa` |

> 桌面端与移动端严格遵循同一份 [spec/codog-v1.md](spec/codog-v1.md) 二进制协议规范，并通过 [spec/test_vectors/vectors.json](spec/test_vectors/vectors.json) 黄金测试向量自动校验跨端字节级互通。

---

## 开发者构建与运行

### 1. 桌面端（Windows / macOS / Linux）

```bash
cd desktop
uv sync --python 3.12 --extra dev
uv run codog          # 启动桌面端 GUI
uv run pytest -v      # 运行核心密码学、黄金向量与词库测试
```

### 2. 移动端（Android / iOS / iPadOS）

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
├── desktop/                         # Python + PySide6 桌面端及 Win/Mac/Linux 打包脚本
├── mobile/                          # Flutter Android / iOS 移动端及打包脚本
└── .github/workflows/build.yml      # 全平台自动化测试与打包 CI 工作流
```

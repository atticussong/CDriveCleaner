# C盘智能清洁助手 · CDriveCleaner

基于分层安全策略的 Windows C 盘空间分析与清洁工具。采用 **.NET 10 + 纯原生 WPF + Win32 API** 构建，**零外部 NuGet 依赖**，程序主体、日志与临时文件全部位于 `D:\CDriveCleaner`，尽量避免对 C 盘造成额外占用。

---

## 快速启动

### 方式一：直接启动已发布版本（推荐）
1. 双击根目录下的 **`启动C盘清洁助手.bat`**；
2. 或直接运行 **`D:\CDriveCleaner\dist\CDriveCleaner.exe`**。

> 运行环境要求：已安装 **.NET 10 Windows Desktop Runtime**（本机开发环境默认自带，无需额外安装）。

### 方式二：通过命令行运行源码
```powershell
dotnet run --project D:\CDriveCleaner\src\CDriveCleaner\CDriveCleaner.csproj -c Release
```

---

## 核心功能模块

1. **🧹 智能分层清理（主视图）**
   - 启动后自动扫描 C 盘与 D 盘实时容量，并快速检测常见可清理缓存项。
   - 支持 **一键全选安全项 (🟢)**、按安全级别筛选（全部 / 安全可清 / 按需决策 / 系统保护区）、查看目录位置。
   - 内置 **🧪 模拟预览 (Dry-Run)** 模式：不删除任何真实文件，精准预演可释放的文件数与字节数。
   - 默认开启 **优先移入回收站**，清理前弹出二次确认汇总，最大程度保障安全。

2. **📊 空间透视（大目录与大文件）**
   - 基于 Win32 `FindFirstFileExW`（大缓冲模式 + 长路径 `\\?\` 支持）与多线程并行遍历，自动跳过 NTFS 符号链接/联接点（Reparse Points），防止循环与重复计数。
   - 一键深度扫描 C 盘，展示 **体积排行目录（含深层大目录）** 与 **超大单文件 Top 60（≥ 100 MB）**，支持直接定位打开。

3. **📦 已装软件与后台服务**
   - 扫描注册表卸载项，按估算体积排序展示已装软件，并标注常见类别提示，支持打开安装目录或调用官方卸载程序。
   - 扫描第三方后台更新/常驻服务（排除 `C:\Windows\` 系统目录），辅助识别开机与后台占用源。

4. **📜 清理日志与统计**
   - 实时记录本次会话累计释放空间、清理文件数与执行模式。
   - 每次清理（含 Dry-Run）自动在 **`D:\CDriveCleaner\logs\`** 生成 UTF-8 日志报告（`cleanup_yyyyMMdd_HHmmss.log`），便于审计追溯。

---

## 三级安全分层策略与防误删保护

| 安全等级 | 标识 | 含义与操作策略 | 典型示例 |
| :--- | :--- | :--- | :--- |
| **安全可清** | 🟢 `Safe` | 确定为临时文件、安装包残留或可自动重建的缓存，支持一键全选与直接清理 | Downloads 安装包、NVIDIA 着色器/OTA 缓存、pip / NuGet / pnpm 缓存、VS Code 扩展缓存、用户/系统 Temp、回收站等 |
| **按需决策** | 🟡 `Caution` | 清理或调整可能影响特定功能（如休眠、旧版回滚、文档离线查看），默认不勾选，需用户主动确认 | 关闭或精简 `hiberfil.sys`、DISM 组件存储清理、清理或迁移应用大目录指引 |
| **系统保护区** | 🔴 `Protected` | 系统核心目录或用户重要配置，**界面锁定不可勾选，执行引擎底层硬性拒绝删除** | `C:\Windows\WinSxS`、`C:\Windows\Installer`、`DriverStore`、`Package Cache`、`%AppData%\Code\User` 等 |

### 底层硬性防护 (`ProtectedPathGuard` / `IsProtectedPath`)
即使跳过界面直接调用底层清理执行器，`CleanupExecutor` 也会对目标路径做规范化校验，严格拦截以下高危路径及其核心保护子树：
- 任意磁盘根目录（如 `C:\`、`D:\`）
- `C:\Windows`、`System32`、`SysWOW64`、`WinSxS`（含子目录）、`Installer`、`DriverStore`、`servicing`、`Fonts`、`Boot`
- `C:\Program Files`、`C:\Program Files (x86)`、`C:\ProgramData`、`C:\ProgramData\Package Cache`
- `C:\Users`、用户主目录、`AppData` / `Local` / `Roaming` 根、`AppData\Roaming\Code\User`、`Documents`、`Desktop`、`OneDrive`

---

## 权限说明（标准模式 vs 管理员模式）

- **标准权限模式**：可直接完成全盘概览、大多数用户目录缓存（`%LocalAppData%`、`Downloads`、回收站等）清理、Dry-Run 模拟以及软件审计。
- **管理员模式**：涉及 `C:\Windows\Temp`、`C:\$WINDOWS.~BT`、NVIDIA ProgramData 驱动包、休眠文件调节（`powercfg`）及 DISM 组件清理（`dism.exe`）等带 `🛡️ 需管理员` 标记的项目时，可点击界面右上角的 **「以管理员重启」** 按钮一键提权。

---

## 项目架构

```text
D:\CDriveCleaner
├── CDriveCleaner.sln                       # 解决方案文件
├── README.md                               # 本文档
├── 启动C盘清洁助手.bat                       # 快捷启动脚本
├── dist\                                   # 发布输出目录 (CDriveCleaner.exe)
├── logs\                                   # 运行时清理日志输出目录
├── src\CDriveCleaner\
│   ├── Models\CleanupModels.cs             # 数据模型、安全分级枚举与体积格式化工具
│   ├── Services\
│   │   ├── IServices.cs                    # 核心服务接口契约
│   │   ├── FastDiskScanner.cs              # Win32 高速磁盘/目录/回收站扫描器
│   │   ├── CleanupRuleEngine.cs            # 三级安全规则引擎
│   │   ├── CleanupExecutor.cs              # 安全防线、Dry-Run、回收站/永久清理执行器
│   │   └── SoftwareAuditService.cs         # 注册表已装软件与后台服务审计
│   ├── ViewModels\MainViewModel.cs         # MVVM 状态管理与异步命令
│   ├── Views\MainWindow.xaml(.cs)          # 主窗口视图
│   ├── Converters\UiConverters.cs          # 值转换器
│   ├── Themes\Styles.xaml                  # Fluent 风格深色主题样式
│   └── App.xaml(.cs)                       # 应用入口与服务装配
└── tests\CDriveCleaner.Tests\
    └── Program.cs                          # 零依赖自包含自动化测试套件
```

---

## 构建、测试与发布命令

在 PowerShell 中执行以下命令：

```powershell
# 1. 编译 Release 版本
dotnet build D:\CDriveCleaner\CDriveCleaner.sln -c Release

# 2. 运行自动化测试套件（含路径保护、扫描精度、Dry-Run 与真实删除测试）
dotnet run --project D:\CDriveCleaner\tests\CDriveCleaner.Tests\CDriveCleaner.Tests.csproj -c Release

# 3. 发布轻量框架依赖版本到 D:\CDriveCleaner\dist\
dotnet publish D:\CDriveCleaner\src\CDriveCleaner\CDriveCleaner.csproj -c Release -o D:\CDriveCleaner\dist --self-contained false
```

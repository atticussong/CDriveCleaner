using System.IO;
using CDriveCleaner.Models;

namespace CDriveCleaner.Services;

public sealed class CleanupRuleEngine : ICleanupRuleEngine
{
    private readonly IDiskScanner _diskScanner;

    public CleanupRuleEngine(IDiskScanner? diskScanner = null)
    {
        _diskScanner = diskScanner ?? new FastDiskScanner();
    }

    public Task<List<CleanupItem>> ScanAllRulesAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        return Task.Run(() => ScanAllRulesCore(progress, ct), ct);
    }

    private List<CleanupItem> ScanAllRulesCore(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.Report("正在加载分层安全清理规则...");
        var items = BuildRuleDefinitions();

        var completed = 0;
        var total = items.Count;

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 2, 2, 4),
            CancellationToken = ct
        };

        Parallel.ForEach(items, parallelOptions, item =>
        {
            using var bgIo = new BackgroundIoScope();
            ct.ThrowIfCancellationRequested();
            MeasureRuleItem(item, ct);

            var done = Interlocked.Increment(ref completed);
            progress?.Report($"正在评估规则 ({done}/{total})：{item.Name}");
        });

        progress?.Report($"规则扫描完成，共评估 {total} 项分层规则。");
        return items;
    }

    private void MeasureRuleItem(CleanupItem item, CancellationToken ct)
    {
        try
        {
            switch (item.Id)
            {
                case "recycle-bin":
                {
                    var (bytes, count) = _diskScanner.MeasureRecycleBin();
                    item.SizeBytes = bytes;
                    item.FileCount = count;
                    item.ExistsOnSystem = bytes > 0 || count > 0;
                    item.StatusText = item.ExistsOnSystem ? "可安全清理" : "无需清理";
                    return;
                }

                case "hiberfil-off":
                {
                    var hiberSize = FastDiskScanner.MeasureSingleFile(@"C:\hiberfil.sys");
                    item.SizeBytes = hiberSize;
                    item.FileCount = hiberSize > 0 ? 1 : 0;
                    item.ExistsOnSystem = hiberSize > 0;
                    item.StatusText = item.ExistsOnSystem ? "待决策 (需管理员)" : "未启用休眠";
                    return;
                }

                case "hiberfil-reduced":
                {
                    var hiberSize = FastDiskScanner.MeasureSingleFile(@"C:\hiberfil.sys");
                    var estimatedReclaim = hiberSize / 2;
                    item.SizeBytes = estimatedReclaim;
                    item.FileCount = hiberSize > 0 ? 1 : 0;
                    item.ExistsOnSystem = hiberSize > 0;
                    item.StatusText = item.ExistsOnSystem ? "待决策 (预计减半)" : "未启用休眠";
                    return;
                }

                case "dism-winsxs":
                {
                    var winSxS = item.TargetPaths.FirstOrDefault() ?? @"C:\Windows\WinSxS";
                    item.ExistsOnSystem = Directory.Exists(winSxS);
                    item.SizeBytes = 0;
                    item.FileCount = 0;
                    item.StatusText = item.ExistsOnSystem ? "按需执行 (官方命令)" : "无需清理";
                    return;
                }
            }

            long totalBytes = 0;
            long totalFiles = 0;
            bool anyExists = false;

            foreach (var targetPath in item.TargetPaths)
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(targetPath))
                {
                    continue;
                }

                if (Directory.Exists(targetPath))
                {
                    anyExists = true;
                    var (bytes, files) = item.ActionKind == CleanupActionKind.DeleteMatchingFiles
                        ? _diskScanner.MeasureMatchingFiles(targetPath, item.FilePatterns, ct)
                        : _diskScanner.MeasureDirectory(targetPath, ct);

                    totalBytes += bytes;
                    totalFiles += files;
                }
                else if (File.Exists(targetPath))
                {
                    anyExists = true;
                    totalBytes += FastDiskScanner.MeasureSingleFile(targetPath);
                    totalFiles += 1;
                }
            }

            item.SizeBytes = totalBytes;
            item.FileCount = totalFiles;
            item.ExistsOnSystem = anyExists && (totalBytes > 0 || totalFiles > 0 || item.Tier == SafetyTier.Protected);

            if (item.Tier == SafetyTier.Protected)
            {
                item.IsSelected = false;
                item.StatusText = anyExists ? "受保护 · 禁止清理" : "目录不存在";
            }
            else if (item.ActionKind == CleanupActionKind.OpenLocationOnly)
            {
                item.IsSelected = false;
                item.StatusText = item.ExistsOnSystem ? "仅建议手动处理" : "无需清理";
            }
            else if (item.ActionKind == CleanupActionKind.RunCommand)
            {
                item.StatusText = item.ExistsOnSystem ? "可按需执行" : "无需清理";
            }
            else if (item.ExistsOnSystem)
            {
                item.StatusText = item.Tier == SafetyTier.Safe
                    ? (item.RequiresAdmin ? "待清理 (需管理员)" : "可安全清理")
                    : (item.RequiresAdmin ? "待决策 (需管理员)" : "按需决策");
            }
            else
            {
                item.StatusText = "无需清理";
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            item.ExistsOnSystem = false;
            item.StatusText = "扫描跳过";
        }
    }

    private static List<CleanupItem> BuildRuleDefinitions()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        var downloadsDir = Path.Combine(userProfile, "Downloads");
        var updaterDirs = DiscoverUpdaterDirectories(localAppData);

        var items = new List<CleanupItem>
        {
            // ==========================
            // Tier 1: SafetyTier.Safe
            // ==========================
            new()
            {
                Id = "downloads-installers",
                Name = "Downloads 目录旧软件安装包",
                Category = "用户下载残留",
                Description = "扫描下载目录中的 *.exe / *.msi / *.msix / *.appx 安装包文件，不影响其他文档或压缩包。",
                Advice = "软件安装完成后安装包已无保留必要，建议清理或将常用安装包转存至 D 盘。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteMatchingFiles,
                TargetPaths = new List<string> { downloadsDir },
                FilePatterns = new List<string> { "*.exe", "*.msi", "*.msix", "*.appx" },
                RequiresAdmin = false
            },
            new()
            {
                Id = "nvidia-dxcache",
                Name = "NVIDIA 显卡着色器缓存",
                Category = "显卡驱动缓存",
                Description = "DirectX / OpenGL 图形程序与游戏编译生成的着色器缓存文件。",
                Advice = "可安全清理；下次进入游戏会自动按需重建缓存，不影响驱动与画质。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string>
                {
                    Path.Combine(localAppData, "NVIDIA", "DXCache"),
                    Path.Combine(localAppData, "NVIDIA", "GLCache")
                },
                RequiresAdmin = false
            },
            new()
            {
                Id = "nvidia-ota",
                Name = "NVIDIA App 残留驱动安装包",
                Category = "显卡驱动缓存",
                Description = "NVIDIA App 在线更新与驱动解压后遗留的历史安装包文件。",
                Advice = "驱动安装完成后历史安装包可直接清除，常可释放数百 MB 至数 GB（需管理员权限）。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string>
                {
                    Path.Combine(programData, "NVIDIA Corporation", "NVIDIA App", "UpdateFramework", "ota-artifacts"),
                    Path.Combine(programData, "NVIDIA Corporation", "Downloader"),
                    @"C:\NVIDIA"
                },
                RequiresAdmin = true
            },
            new()
            {
                Id = "pip-cache",
                Name = "Python pip 下载缓存",
                Category = "开发工具缓存",
                Description = "pip 安装 Python 第三方库时保留的 wheel 与压缩包缓存。",
                Advice = "完全安全，不影响已创建的虚拟环境与已安装的 Python 包。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string> { Path.Combine(localAppData, "pip", "cache") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "vscode-cache",
                Name = "VS Code 插件安装包与崩溃缓存",
                Category = "开发工具缓存",
                Description = "VS Code 历史扩展 VSIX 缓存、崩溃转储与字节码缓存（严格不触碰 Code\\User 配置）。",
                Advice = "可放心清理，所有个人设置、快捷键及已安装扩展均完整保留。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string>
                {
                    Path.Combine(appData, "Code", "CachedExtensionVSIXs"),
                    Path.Combine(appData, "Code", "Crashpad"),
                    Path.Combine(appData, "Code", "CachedData")
                },
                RequiresAdmin = false
            },
            new()
            {
                Id = "vscode-cpptools",
                Name = "VS Code C/C++ 预编译头索引缓存",
                Category = "开发工具缓存",
                Description = "C/C++ IntelliSense 为历史工程生成的 ipch 预编译头索引，极易膨胀至数 GB。",
                Advice = "可安全清理，下次打开 C/C++ 项目时会自动按需重建索引。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string>
                {
                    Path.Combine(localAppData, "Microsoft", "vscode-cpptools", "ipch")
                },
                RequiresAdmin = false
            },
            new()
            {
                Id = "app-updaters",
                Name = "桌面软件自动更新残留目录",
                Category = "应用更新残留",
                Description = "自动发现并清理 LocalAppData 下各桌面应用升级残留的 *-updater 缓存目录。",
                Advice = "软件更新完成后历史安装缓存不再需要，清理后不影响程序运行。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = updaterDirs,
                RequiresAdmin = false
            },
            new()
            {
                Id = "user-temp",
                Name = "当前用户临时文件",
                Category = "系统临时文件",
                Description = "当前用户在运行安装器与软件时产生的临时文件（%LocalAppData%\\Temp）。",
                Advice = "可随时安全清理，正在被程序占用的文件会自动跳过。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string> { Path.Combine(localAppData, "Temp") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "windows-temp",
                Name = "系统临时文件",
                Category = "系统临时文件",
                Description = "Windows 系统服务与驱动安装产生的临时文件目录（C:\\Windows\\Temp）。",
                Advice = "需管理员权限清理，系统当前占用的文件会自动跳过，不影响稳定性。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string> { Path.Combine(windowsDir, "Temp") },
                RequiresAdmin = true
            },
            new()
            {
                Id = "recycle-bin",
                Name = "回收站",
                Category = "系统垃圾",
                Description = "已删除但仍占据磁盘空间的回收站文件。",
                Advice = "清空前请确认回收站内无需要还原的文件。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.EmptyRecycleBin,
                TargetPaths = new List<string>(),
                RequiresAdmin = false
            },
            new()
            {
                Id = "qqnt-update-zips",
                Name = "QQNT 更新压缩包残留",
                Category = "应用更新残留",
                Description = "新版 QQ（QQNT）升级后残留在安装目录中的 *.zip 更新包。",
                Advice = "仅删除 zip 压缩包，不触碰程序运行目录与聊天数据（需管理员权限）。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteMatchingFiles,
                TargetPaths = new List<string> { Path.Combine(programFiles, "Tencent", "QQNT", "versions") },
                FilePatterns = new List<string> { "*.zip" },
                RequiresAdmin = true
            },
            new()
            {
                Id = "jianying-cache",
                Name = "剪映缓存",
                Category = "音视频缓存",
                Description = "剪映专业版产生的预览渲染与素材缓存，不涉及剪辑草稿工程。",
                Advice = "可安全清理；建议在剪映设置中将缓存和草稿目录迁移至 D 盘。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string> { Path.Combine(localAppData, "JianyingPro", "User Data", "Cache") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "nuget-cache",
                Name = ".NET NuGet 包缓存",
                Category = "开发工具缓存",
                Description = "本地全局 NuGet 依赖包缓存（%UserProfile%\\.nuget\\packages）。",
                Advice = "可安全清理，下次编译 .NET 项目时自动按需还原；也可配置环境变量迁移至 D 盘。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string> { Path.Combine(userProfile, ".nuget", "packages") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "pnpm-cache",
                Name = "pnpm 下载缓存",
                Category = "开发工具缓存",
                Description = "pnpm 包管理器临时下载与元数据缓存（不触碰全局 store 硬链接仓库）。",
                Advice = "可安全清理，不影响已有前端项目的依赖。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string> { Path.Combine(localAppData, "pnpm-cache") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "codex-tmp",
                Name = "AI / Codex 临时与备份文件",
                Category = "开发工具缓存",
                Description = "Codex / AI 工具遗留的 .tmp 临时文件与待删会话备份目录。",
                Advice = "仅清理临时与待删备份，不触碰正常配置及当前活跃会话。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string>
                {
                    Path.Combine(userProfile, ".codex", ".tmp"),
                    Path.Combine(userProfile, ".codex-session-delete")
                },
                RequiresAdmin = false
            },
            new()
            {
                Id = "game-shader-cache",
                Name = "游戏着色器缓存",
                Category = "游戏缓存",
                Description = "Direct3D 及大型游戏在 C 盘生成的着色器管线缓存。",
                Advice = "清理后游戏首次启动会自动重新编译着色器，不影响游戏进度与存档。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectoryContents,
                TargetPaths = new List<string>
                {
                    Path.Combine(programData, "Hogwarts Legacy"),
                    Path.Combine(localAppData, "D3DSCache")
                },
                RequiresAdmin = false
            },
            new()
            {
                Id = "windows-bt",
                Name = "Windows 更新临时残留",
                Category = "系统更新残留",
                Description = "Windows 功能更新完成后残留在 C 盘根目录的 $WINDOWS.~BT 临时文件夹。",
                Advice = "若当前系统运行稳定且无需回退旧版本，可安全删除释放大量空间（需管理员权限）。",
                Tier = SafetyTier.Safe,
                ActionKind = CleanupActionKind.DeleteDirectory,
                TargetPaths = new List<string> { @"C:\$WINDOWS.~BT" },
                RequiresAdmin = true
            },

            // ==========================
            // Tier 2: SafetyTier.Caution
            // ==========================
            new()
            {
                Id = "hiberfil-off",
                Name = "关闭休眠并删除 C:\\hiberfil.sys",
                Category = "系统休眠与电源",
                Description = "执行 powercfg -h off 彻底关闭休眠，立即释放整个休眠文件空间（常达数 GB 至数十 GB）。",
                Advice = "适合台式机或不使用休眠的用户；关闭后仍可正常“睡眠”，与“精简休眠”二选一。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.RunCommand,
                TargetPaths = new List<string> { @"C:\hiberfil.sys" },
                CommandFileName = "powercfg.exe",
                CommandArguments = "-h off",
                RequiresAdmin = true
            },
            new()
            {
                Id = "hiberfil-reduced",
                Name = "精简休眠文件（保留快速启动，体积减半）",
                Category = "系统休眠与电源",
                Description = "执行 powercfg /h /type reduced 保留快速启动，同时将休眠文件体积压缩约 50%。",
                Advice = "兼顾开机速度与空间释放；若已勾选“关闭休眠”，无需重复勾选此项。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.RunCommand,
                TargetPaths = new List<string> { @"C:\hiberfil.sys" },
                CommandFileName = "powercfg.exe",
                CommandArguments = "/h /type reduced",
                RequiresAdmin = true
            },
            new()
            {
                Id = "dism-winsxs",
                Name = "清理 Windows 组件存储旧版本 (DISM)",
                Category = "系统组件维护",
                Description = "调用微软官方 DISM 工具清理 WinSxS 中已过期的系统更新旧组件。",
                Advice = "执行耗时约 1–5 分钟，安全合规；严禁直接手动删除 WinSxS 目录。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.RunCommand,
                TargetPaths = new List<string> { Path.Combine(windowsDir, "WinSxS") },
                CommandFileName = "dism.exe",
                CommandArguments = "/online /Cleanup-Image /StartComponentCleanup",
                RequiresAdmin = true
            },
            new()
            {
                Id = "pnpm-store-prune",
                Name = "清理未引用的 pnpm 全局仓库",
                Category = "开发工具维护",
                Description = "执行 pnpm store prune 移除已不再被任何项目引用的孤立依赖包。",
                Advice = "不会破坏现有项目；如需彻底释放 C 盘，可在 pnpm 配置中将 store-dir 移至 D 盘。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.RunCommand,
                TargetPaths = new List<string> { Path.Combine(localAppData, "pnpm", "store") },
                CommandFileName = "cmd.exe",
                CommandArguments = "/c pnpm store prune",
                RequiresAdmin = false
            },
            new()
            {
                Id = "wolfram-docs",
                Name = "Wolfram Mathematica 离线文档",
                Category = "专业软件可选组件",
                Description = "Mathematica 体积庞大的本地英文离线帮助文档目录（通常超过 5 GB）。",
                Advice = "可联网查阅官方文档时可删除以大幅腾出空间；若需离线帮助请勿勾选。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.DeleteDirectory,
                TargetPaths = new List<string>
                {
                    Path.Combine(programFiles, "Common Files", "Wolfram Research", "Documentation.en-us")
                },
                RequiresAdmin = true
            },
            new()
            {
                Id = "wps-cache-guide",
                Name = "WPS Office 缓存与备份",
                Category = "办公软件指引",
                Description = "WPS 本地缓存、模板与云文档备份目录，直接删除可能导致未同步草稿丢失。",
                Advice = "建议在 WPS「设置 -> 清理缓存 / 备份中心」内手动清理，并将默认文件缓存目录迁移至 D 盘。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string>
                {
                    Path.Combine(appData, "kingsoft"),
                    Path.Combine(localAppData, "Kingsoft")
                },
                RequiresAdmin = false
            },
            new()
            {
                Id = "tencent-guide",
                Name = "微信 / QQ / 腾讯会议应用数据",
                Category = "通信软件指引",
                Description = "包含聊天文件、媒体缓存及会议记录等个人重要数据。",
                Advice = "切勿直接删除目录！请在应用内通过「存储空间管理」清理缓存，并将数据存储位置迁移至 D 盘。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string>
                {
                    Path.Combine(appData, "Tencent"),
                    Path.Combine(appData, "QQEX")
                },
                RequiresAdmin = false
            },
            new()
            {
                Id = "vs-packages-guide",
                Name = "Visual Studio 安装包缓存",
                Category = "开发工具指引",
                Description = "Visual Studio 修复、修改工作负载及升级所依赖的本地组件包缓存。",
                Advice = "请通过 Visual Studio Installer 管理不需要的工作负载，或在安装器中将下载缓存路径改为 D 盘。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string>
                {
                    Path.Combine(programData, "Microsoft", "VisualStudio", "Packages")
                },
                RequiresAdmin = false
            },
            new()
            {
                Id = "browser-cache-guide",
                Name = "Chrome / Edge 浏览器缓存",
                Category = "浏览器指引",
                Description = "浏览器配置与网页缓存目录（含书签、密码、扩展和登录态）。",
                Advice = "建议在浏览器内按 Ctrl+Shift+Delete 仅清理「缓存的图片和文件」，避免误清账号登录数据。",
                Tier = SafetyTier.Caution,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string>
                {
                    Path.Combine(localAppData, "Google", "Chrome"),
                    Path.Combine(localAppData, "Microsoft", "Edge")
                },
                RequiresAdmin = false
            },

            // ==========================
            // Tier 3: SafetyTier.Protected
            // ==========================
            new()
            {
                Id = "protected-winsxs",
                Name = "Windows 组件存储 (WinSxS)",
                Category = "系统核心保护区",
                Description = "Windows 核心系统文件硬链接与更新清单所在目录，大量文件与 System32 共享同一份物理数据。",
                Advice = "严禁手动删除！破坏后会导致系统无法更新或无法启动；如需缩减请使用按需决策区的 DISM 官方清理。",
                Tier = SafetyTier.Protected,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string> { Path.Combine(windowsDir, "WinSxS") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "protected-installer",
                Name = "Windows Installer 安装补丁库",
                Category = "系统核心保护区",
                Description = "存放所有 MSI 软件的卸载脚本、修复文件与补丁元数据。",
                Advice = "严禁手动删除！删除后 Office、Visual Studio、驱动等软件将无法卸载、修复或升级。",
                Tier = SafetyTier.Protected,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string> { Path.Combine(windowsDir, "Installer") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "protected-driverstore",
                Name = "Windows 驱动仓库 (DriverStore)",
                Category = "系统核心保护区",
                Description = "存储所有已签名的硬件驱动程序包（显卡、声卡、网卡、芯片组等）。",
                Advice = "严禁手动删除！若需清理过期驱动包请使用系统磁盘清理或管理员命令行 pnputil。",
                Tier = SafetyTier.Protected,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string> { Path.Combine(windowsDir, "System32", "DriverStore") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "protected-pkgcache",
                Name = "ProgramData 软件包缓存 (Package Cache)",
                Category = "系统核心保护区",
                Description = "VC++ 运行库、.NET SDK、Visual Studio 等工具维护与卸载所需的关键缓存。",
                Advice = "严禁手动删除！强行清理将导致开发环境与系统运行库无法修复或更新。",
                Tier = SafetyTier.Protected,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string> { Path.Combine(programData, "Package Cache") },
                RequiresAdmin = false
            },
            new()
            {
                Id = "protected-vscode-user",
                Name = "VS Code 用户配置目录 (Code\\User)",
                Category = "个人配置保护区",
                Description = "保存 settings.json、快捷键、代码片段与工作区状态等个人配置。",
                Advice = "已纳入永久保护区，任何自动清理规则均绝对禁止触碰此目录。",
                Tier = SafetyTier.Protected,
                ActionKind = CleanupActionKind.OpenLocationOnly,
                TargetPaths = new List<string> { Path.Combine(appData, "Code", "User") },
                RequiresAdmin = false
            }
        };

        return items;
    }

    private static List<string> DiscoverUpdaterDirectories(string localAppData)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(localAppData) || !Directory.Exists(localAppData))
        {
            return result;
        }

        try
        {
            foreach (var dir in Directory.EnumerateDirectories(localAppData, "*-updater", SearchOption.TopDirectoryOnly))
            {
                if (!FastDiskScanner.IsReparsePoint(dir))
                {
                    result.Add(dir);
                }
            }
        }
        catch
        {
            // Ignore enumeration errors.
        }

        result.Sort(StringComparer.OrdinalIgnoreCase);
        return result;
    }
}

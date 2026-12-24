using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using CDriveCleaner.Models;
using Microsoft.Win32;

namespace CDriveCleaner.Services;

public sealed class SoftwareAuditService : ISoftwareAuditService
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;

    private static readonly string[] UpdaterKeywords =
    {
        "update", "updater", "daemon", "service", "helper",
        "agent", "crash", "telemetry", "upgrade", "assistant", "monitor"
    };

    public Task<(List<InstalledAppEntry> Apps, List<BackgroundServiceEntry> Services)> ScanInstalledAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            progress?.Report("正在扫描已安装软件列表...");
            var apps = ScanInstalledApps(ct);

            progress?.Report($"已发现 {apps.Count} 个软件，正在审计第三方后台服务...");
            var services = ScanThirdPartyServices(ct);

            progress?.Report($"软件与服务审计完成：{apps.Count} 个已装软件，{services.Count} 个第三方后台服务。");
            return (apps, services);
        }, ct);
    }

    public bool LaunchUninstaller(InstalledAppEntry app, out string errorMessage)
    {
        errorMessage = string.Empty;
        if (app is null || string.IsNullOrWhiteSpace(app.UninstallString))
        {
            errorMessage = "该软件未提供可用的卸载命令。";
            return false;
        }

        try
        {
            var (fileName, arguments) = ParseCommandLine(app.UninstallString);
            if (string.IsNullOrWhiteSpace(fileName))
            {
                errorMessage = "无法解析该软件的卸载程序路径。";
                return false;
            }

            var startInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true
            };

            Process.Start(startInfo);
            return true;
        }
        catch (Exception ex)
        {
            errorMessage = $"启动卸载程序失败：{ex.Message}";
            return false;
        }
    }

    public void OpenInExplorer(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            var cleaned = path.Trim().Trim('"');
            if (cleaned.StartsWith("shell:", StringComparison.OrdinalIgnoreCase))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", cleaned) { UseShellExecute = true });
                return;
            }

            if (File.Exists(cleaned))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{cleaned}\"") { UseShellExecute = true });
                return;
            }

            if (Directory.Exists(cleaned))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{cleaned}\"") { UseShellExecute = true });
                return;
            }

            // Walk up to nearest existing parent folder
            var current = cleaned;
            while (!string.IsNullOrEmpty(current))
            {
                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                if (Directory.Exists(parent))
                {
                    Process.Start(new ProcessStartInfo("explorer.exe", $"\"{parent}\"") { UseShellExecute = true });
                    return;
                }

                current = parent;
            }
        }
        catch
        {
            // Ignore explorer launch errors.
        }
    }

    private static List<InstalledAppEntry> ScanInstalledApps(CancellationToken ct)
    {
        var map = new Dictionary<string, InstalledAppEntry>(StringComparer.OrdinalIgnoreCase);

        ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", map, ct);
        ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", map, ct);
        ReadUninstallHive(RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", map, ct);

        return map.Values
            .OrderByDescending(a => a.EstimatedSizeBytes)
            .ThenBy(a => a.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    private static void ReadUninstallHive(
        RegistryHive hive,
        RegistryView view,
        string subKeyPath,
        Dictionary<string, InstalledAppEntry> map,
        CancellationToken ct)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var uninstallKey = baseKey.OpenSubKey(subKeyPath);
            if (uninstallKey is null)
            {
                return;
            }

            foreach (var subKeyName in uninstallKey.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var appKey = uninstallKey.OpenSubKey(subKeyName);
                    if (appKey is null)
                    {
                        continue;
                    }

                    if (ReadInt(appKey, "SystemComponent") == 1)
                    {
                        continue;
                    }

                    if (!string.IsNullOrWhiteSpace(ReadString(appKey, "ParentKeyName")))
                    {
                        continue;
                    }

                    var displayName = ReadString(appKey, "DisplayName").Trim();
                    if (string.IsNullOrEmpty(displayName))
                    {
                        continue;
                    }

                    var version = ReadString(appKey, "DisplayVersion").Trim();
                    var publisher = ReadString(appKey, "Publisher").Trim();
                    var installLocation = CleanLocationPath(ReadString(appKey, "InstallLocation"));
                    var uninstallString = ReadString(appKey, "UninstallString").Trim();
                    if (string.IsNullOrEmpty(uninstallString))
                    {
                        uninstallString = ReadString(appKey, "QuietUninstallString").Trim();
                    }

                    if (string.IsNullOrEmpty(installLocation))
                    {
                        installLocation = InferInstallLocation(ReadString(appKey, "DisplayIcon"), uninstallString);
                    }

                    var estimatedKb = ReadLong(appKey, "EstimatedSize");
                    var estimatedBytes = estimatedKb > 0 ? estimatedKb * 1024L : 0L;

                    var (categoryHint, isPotentialBloat) = ClassifyApp(displayName, publisher);

                    var entry = new InstalledAppEntry
                    {
                        DisplayName = displayName,
                        Version = version,
                        Publisher = publisher,
                        InstallLocation = installLocation,
                        UninstallString = uninstallString,
                        EstimatedSizeBytes = estimatedBytes,
                        IsPotentialBloat = isPotentialBloat,
                        CategoryHint = categoryHint
                    };

                    var dedupeKey = $"{displayName}|{version}";
                    if (!map.TryGetValue(dedupeKey, out var existing) || IsRicherEntry(entry, existing))
                    {
                        map[dedupeKey] = entry;
                    }
                }
                catch
                {
                    // Skip unreadable subkeys.
                }
            }
        }
        catch
        {
            // Ignore inaccessible hive.
        }
    }

    private static List<BackgroundServiceEntry> ScanThirdPartyServices(CancellationToken ct)
    {
        var results = new List<BackgroundServiceEntry>();
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windowsDir))
        {
            windowsDir = @"C:\Windows";
        }
        windowsDir = windowsDir.TrimEnd('\\');

        IntPtr scmHandle = IntPtr.Zero;
        try
        {
            scmHandle = OpenSCManagerW(null, null, ScManagerConnect);
        }
        catch
        {
            scmHandle = IntPtr.Zero;
        }

        try
        {
            using var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesKey is null)
            {
                return results;
            }

            foreach (var serviceName in servicesKey.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();

                try
                {
                    using var svcKey = servicesKey.OpenSubKey(serviceName);
                    if (svcKey is null)
                    {
                        continue;
                    }

                    var svcType = ReadInt(svcKey, "Type");
                    // Keep only user-mode Win32 services (0x10 OwnProcess / 0x20 ShareProcess)
                    if ((svcType & 0x30) == 0)
                    {
                        continue;
                    }

                    var rawImagePath = ReadString(svcKey, "ImagePath").Trim();
                    if (string.IsNullOrEmpty(rawImagePath))
                    {
                        continue;
                    }

                    var expandedPath = NormalizeServiceImagePath(rawImagePath, windowsDir);
                    if (string.IsNullOrEmpty(expandedPath))
                    {
                        continue;
                    }

                    // Skip built-in Windows OS services residing under C:\Windows
                    if (IsInsideDirectory(expandedPath, windowsDir))
                    {
                        continue;
                    }

                    var displayName = ReadString(svcKey, "DisplayName").Trim();
                    if (string.IsNullOrEmpty(displayName) || displayName.StartsWith('@'))
                    {
                        displayName = serviceName;
                    }

                    var startMode = ReadInt(svcKey, "Start");
                    var delayed = ReadInt(svcKey, "DelayedAutostart") == 1;
                    var startText = startMode switch
                    {
                        2 => delayed ? "自动(延迟)" : "自动",
                        3 => "手动",
                        4 => "已禁用",
                        _ => "系统"
                    };

                    var runtimeState = QueryServiceRuntimeState(scmHandle, serviceName);
                    var statusText = string.IsNullOrEmpty(runtimeState)
                        ? startText
                        : $"{runtimeState} · {startText}";

                    var isUpdater = MatchesUpdaterKeyword(serviceName)
                        || MatchesUpdaterKeyword(displayName)
                        || MatchesUpdaterKeyword(expandedPath);

                    results.Add(new BackgroundServiceEntry
                    {
                        ServiceName = serviceName,
                        DisplayName = displayName,
                        Status = statusText,
                        BinaryPath = expandedPath,
                        IsThirdPartyUpdater = isUpdater
                    });
                }
                catch
                {
                    // Skip unreadable service subkeys.
                }
            }
        }
        catch
        {
            // Ignore registry errors.
        }
        finally
        {
            if (scmHandle != IntPtr.Zero)
            {
                CloseServiceHandle(scmHandle);
            }
        }

        return results
            .OrderByDescending(s => s.IsThirdPartyUpdater)
            .ThenByDescending(s => s.Status.StartsWith("运行中", StringComparison.Ordinal))
            .ThenBy(s => s.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    private static (string CategoryHint, bool IsPotentialBloat) ClassifyApp(string displayName, string publisher)
    {
        var combined = $"{displayName} {publisher}";

        if (ContainsAny(combined, "360", "鲁大师", "电脑管家", "金山毒霸", "2345", "McAfee", "Norton", "Avast", "驱动精灵", "驱动人生"))
        {
            return ("安全/预装助手", true);
        }

        if (ContainsAny(combined, "Wallpaper", "小鸟壁纸", "元气壁纸", "飞火壁纸", "Lively", "Rainmeter"))
        {
            var bloat = ContainsAny(combined, "小鸟壁纸", "元气壁纸", "飞火壁纸");
            return ("壁纸/美化", bloat);
        }

        if (ContainsAny(combined, "百度网盘", "BaiduNetdisk", "迅雷", "Thunder", "夸克网盘", "阿里云盘", "OneDrive", "IDM"))
        {
            var bloat = ContainsAny(combined, "百度网盘", "BaiduNetdisk", "迅雷", "Thunder");
            return ("网盘/下载", bloat);
        }

        if (ContainsAny(combined, "爱奇艺", "优酷", "腾讯视频", "芒果TV", "剪映", "Jianying", "Bilibili", "OBS", "PotPlayer", "VLC", "Premiere", "DaVinci"))
        {
            var bloat = ContainsAny(combined, "爱奇艺", "优酷", "腾讯视频", "芒果TV");
            return ("视频/影音", bloat);
        }

        if (ContainsAny(combined, "Steam", "Epic Games", "WeGame", "Ubisoft", "EA app", "Battle.net", "Riot", "HoYoPlay", "米哈游", "Origin", "GOG", "Xbox"))
        {
            return ("游戏平台", false);
        }

        if (ContainsAny(combined, "Visual Studio", "VS Code", "Python", "Node.js", "Git", "Docker", "JetBrains", "PyCharm", "IntelliJ", "Cursor", "CUDA", "CMake", "LLVM", ".NET", "Wolfram", "MATLAB", "SDK", "JDK"))
        {
            return ("开发工具", false);
        }

        if (ContainsAny(combined, "WPS", "Microsoft 365", "Office", "微信", "WeChat", "QQ", "钉钉", "飞书", "腾讯会议", "Zoom", "Notion", "Adobe"))
        {
            return ("办公/通信", false);
        }

        if (ContainsAny(combined, "Chrome", "Edge", "Firefox", "Brave", "Opera", "Arc"))
        {
            return ("浏览器", false);
        }

        if (ContainsAny(combined, "NVIDIA", "AMD", "Intel", "Realtek", "Logitech", "Razer", "Corsair", "ASUS", "Lenovo", "Dell", "HP "))
        {
            return ("硬件/驱动套件", false);
        }

        return ("常规应用", false);
    }

    private static (string FileName, string Arguments) ParseCommandLine(string commandLine)
    {
        var trimmed = commandLine.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return (string.Empty, string.Empty);
        }

        if (trimmed[0] == '"')
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
            {
                var exe = trimmed[1..endQuote].Trim();
                var args = endQuote + 1 < trimmed.Length ? trimmed[(endQuote + 1)..].Trim() : string.Empty;
                return (exe, args);
            }
        }

        // Handle unquoted paths that may contain spaces, e.g. C:\Program Files\App\uninst.exe /S
        string[] extensions = { ".exe", ".msi", ".bat", ".cmd", ".com" };
        foreach (var ext in extensions)
        {
            var idx = trimmed.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            while (idx >= 0)
            {
                var end = idx + ext.Length;
                if (end == trimmed.Length || char.IsWhiteSpace(trimmed[end]))
                {
                    var candidate = trimmed[..end].Trim();
                    var args = end < trimmed.Length ? trimmed[end..].Trim() : string.Empty;
                    return (candidate, args);
                }

                idx = trimmed.IndexOf(ext, end, StringComparison.OrdinalIgnoreCase);
            }
        }

        var firstSpace = trimmed.IndexOf(' ');
        if (firstSpace > 0)
        {
            return (trimmed[..firstSpace], trimmed[(firstSpace + 1)..].Trim());
        }

        return (trimmed, string.Empty);
    }

    private static string NormalizeServiceImagePath(string rawImagePath, string windowsDir)
    {
        var expanded = Environment.ExpandEnvironmentVariables(rawImagePath).Trim();
        if (expanded.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            expanded = expanded[4..];
        }
        else if (expanded.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            expanded = Path.Combine(windowsDir, expanded[12..]);
        }
        else if (expanded.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
        {
            expanded = Path.Combine(windowsDir, expanded);
        }

        var (exePath, _) = ParseCommandLine(expanded);
        return exePath.Trim().Trim('"');
    }

    private static string QueryServiceRuntimeState(IntPtr scmHandle, string serviceName)
    {
        if (scmHandle == IntPtr.Zero)
        {
            return string.Empty;
        }

        var svcHandle = OpenServiceW(scmHandle, serviceName, ServiceQueryStatus);
        if (svcHandle == IntPtr.Zero)
        {
            return string.Empty;
        }

        try
        {
            if (QueryServiceStatus(svcHandle, out var status))
            {
                return status.dwCurrentState switch
                {
                    1 => "已停止",
                    2 => "启动中",
                    3 => "停止中",
                    4 => "运行中",
                    5 => "恢复中",
                    6 => "暂停中",
                    7 => "已暂停",
                    _ => string.Empty
                };
            }
        }
        catch
        {
            // Ignore query failures.
        }
        finally
        {
            CloseServiceHandle(svcHandle);
        }

        return string.Empty;
    }

    private static bool MatchesUpdaterKeyword(string text)
    {
        foreach (var kw in UpdaterKeywords)
        {
            if (text.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static bool ContainsAny(string text, params string[] keywords)
    {
        foreach (var kw in keywords)
        {
            if (text.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsInsideDirectory(string filePath, string dirPath)
    {
        if (filePath.Equals(dirPath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return filePath.Length > dirPath.Length
            && filePath.StartsWith(dirPath, StringComparison.OrdinalIgnoreCase)
            && filePath[dirPath.Length] == '\\';
    }

    private static bool IsRicherEntry(InstalledAppEntry candidate, InstalledAppEntry existing)
    {
        if (candidate.EstimatedSizeBytes > existing.EstimatedSizeBytes)
        {
            return true;
        }

        if (candidate.EstimatedSizeBytes == existing.EstimatedSizeBytes)
        {
            if (string.IsNullOrEmpty(existing.InstallLocation) && !string.IsNullOrEmpty(candidate.InstallLocation))
            {
                return true;
            }

            if (string.IsNullOrEmpty(existing.UninstallString) && !string.IsNullOrEmpty(candidate.UninstallString))
            {
                return true;
            }
        }

        return false;
    }

    private static string CleanLocationPath(string raw)
    {
        var cleaned = raw.Trim().Trim('"');
        return Directory.Exists(cleaned) ? cleaned : string.Empty;
    }

    private static string InferInstallLocation(string displayIcon, string uninstallString)
    {
        foreach (var source in new[] { displayIcon, uninstallString })
        {
            if (string.IsNullOrWhiteSpace(source))
            {
                continue;
            }

            var candidate = source.Trim();
            var commaIndex = candidate.IndexOf(',');
            if (commaIndex > 0)
            {
                candidate = candidate[..commaIndex];
            }

            var (exePath, _) = ParseCommandLine(candidate);
            if (string.IsNullOrWhiteSpace(exePath) ||
                exePath.Contains("msiexec", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                var dir = Path.GetDirectoryName(exePath);
                if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
                {
                    return dir;
                }
            }
            catch
            {
                // Ignore invalid path strings.
            }
        }

        return string.Empty;
    }

    private static string ReadString(RegistryKey key, string valueName)
        => key.GetValue(valueName)?.ToString() ?? string.Empty;

    private static int ReadInt(RegistryKey key, string valueName)
    {
        var val = key.GetValue(valueName);
        if (val is int i) return i;
        if (val is long l) return (int)l;
        return int.TryParse(val?.ToString(), out var parsed) ? parsed : 0;
    }

    private static long ReadLong(RegistryKey key, string valueName)
    {
        var val = key.GetValue(valueName);
        if (val is int i) return i;
        if (val is long l) return l;
        return long.TryParse(val?.ToString(), out var parsed) ? parsed : 0;
    }

    #region Win32 Service Control Manager Interop

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(
        string? lpMachineName,
        string? lpDatabaseName,
        uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(
        IntPtr hSCManager,
        string lpServiceName,
        uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(
        IntPtr hService,
        out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    #endregion
}

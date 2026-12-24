using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using CDriveCleaner.Models;

namespace CDriveCleaner.Services;

public sealed class CleanupExecutor : ICleanupExecutor
{
    private const string DefaultLogDirectory = @"D:\CDriveCleaner\logs";

    private const uint FoDelete = 0x0003;
    private const ushort FofSilent = 0x0004;
    private const ushort FofNoConfirmation = 0x0010;
    private const ushort FofAllowUndo = 0x0040;
    private const ushort FofNoErrorUi = 0x0400;

    private const uint SherbNoConfirmation = 0x00000001;
    private const uint SherbNoProgressUi = 0x00000002;
    private const uint SherbNoSound = 0x00000004;

    private static readonly HashSet<string> AllowedCommandBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "powercfg.exe",
        "dism.exe",
        "cmd.exe",
        "pnpm",
        "pnpm.cmd"
    };

    private static readonly string[] ProtectedSubtrees;
    private static readonly HashSet<string> ProtectedExactRoots;

    static CleanupExecutor()
    {
        var windowsDir = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if (string.IsNullOrEmpty(windowsDir))
        {
            windowsDir = @"C:\Windows";
        }

        var programFiles = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        if (string.IsNullOrEmpty(programFiles))
        {
            programFiles = @"C:\Program Files";
        }

        var programFilesX86 = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        if (string.IsNullOrEmpty(programFilesX86))
        {
            programFilesX86 = @"C:\Program Files (x86)";
        }

        var programData = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        if (string.IsNullOrEmpty(programData))
        {
            programData = @"C:\ProgramData";
        }

        var userProfile = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        var appData = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        var localAppData = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        var documents = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
        var desktop = NormalizePathForCheck(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));

        var subtrees = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Windows\System32",
            @"C:\Windows\SysWOW64",
            @"C:\Windows\WinSxS",
            @"C:\Windows\Installer",
            @"C:\Windows\System32\DriverStore",
            @"C:\Windows\servicing",
            @"C:\Windows\Fonts",
            @"C:\Windows\Boot",
            @"C:\ProgramData\Package Cache",
            Path.Combine(windowsDir, "System32"),
            Path.Combine(windowsDir, "SysWOW64"),
            Path.Combine(windowsDir, "WinSxS"),
            Path.Combine(windowsDir, "Installer"),
            Path.Combine(windowsDir, "System32", "DriverStore"),
            Path.Combine(windowsDir, "servicing"),
            Path.Combine(windowsDir, "Fonts"),
            Path.Combine(windowsDir, "Boot"),
            Path.Combine(programData, "Package Cache")
        };

        if (!string.IsNullOrEmpty(appData))
        {
            subtrees.Add(Path.Combine(appData, "Code", "User"));
        }

        if (!string.IsNullOrEmpty(documents))
        {
            subtrees.Add(documents);
        }

        if (!string.IsNullOrEmpty(desktop))
        {
            subtrees.Add(desktop);
        }

        if (!string.IsNullOrEmpty(userProfile))
        {
            subtrees.Add(Path.Combine(userProfile, "Documents"));
            subtrees.Add(Path.Combine(userProfile, "Desktop"));
            subtrees.Add(Path.Combine(userProfile, "OneDrive"));
        }

        ProtectedSubtrees = subtrees
            .Select(NormalizePathForCheck)
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        ProtectedExactRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Windows",
            @"C:\Program Files",
            @"C:\Program Files\Common Files",
            @"C:\Program Files (x86)",
            @"C:\ProgramData",
            @"C:\Users",
            windowsDir,
            programFiles,
            Path.Combine(programFiles, "Common Files"),
            programFilesX86,
            programData
        };

        if (!string.IsNullOrEmpty(userProfile))
        {
            ProtectedExactRoots.Add(userProfile);
            ProtectedExactRoots.Add(Path.Combine(userProfile, "AppData"));
            ProtectedExactRoots.Add(Path.Combine(userProfile, "AppData", "Local"));
            ProtectedExactRoots.Add(Path.Combine(userProfile, "AppData", "Roaming"));
            ProtectedExactRoots.Add(Path.Combine(userProfile, "AppData", "LocalLow"));
        }

        if (!string.IsNullOrEmpty(localAppData))
        {
            ProtectedExactRoots.Add(localAppData);
        }

        if (!string.IsNullOrEmpty(appData))
        {
            ProtectedExactRoots.Add(appData);
            ProtectedExactRoots.Add(Path.Combine(appData, "Code"));
        }
    }

    public CleanupExecutor(string? logDirectory = null)
    {
        LogDirectory = string.IsNullOrWhiteSpace(logDirectory) ? DefaultLogDirectory : logDirectory;
    }

    public string LogDirectory { get; }

    public bool IsAdministrator
    {
        get
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }
    }

    public bool IsProtectedPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return true;
        }

        string normalized;
        try
        {
            normalized = NormalizePathForCheck(path);
        }
        catch
        {
            return true;
        }

        if (string.IsNullOrEmpty(normalized))
        {
            return true;
        }

        // 1. Block any drive root (e.g., C:\, D:\) or UNC root
        var root = Path.GetPathRoot(normalized);
        if (string.IsNullOrEmpty(root) ||
            string.Equals(normalized.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 2. Block exact critical root folders
        if (ProtectedExactRoots.Contains(normalized))
        {
            return true;
        }

        // 3. Block any path inside, equal to, OR an ancestor of a protected subtree
        foreach (var protectedTree in ProtectedSubtrees)
        {
            if (IsSameOrSubPath(normalized, protectedTree) || IsSameOrSubPath(protectedTree, normalized))
            {
                return true;
            }
        }

        // 4. Block generic per-user critical folders under C:\Users\<anyuser>\...
        if (IsProtectedUserProfilePath(normalized))
        {
            return true;
        }

        return false;
    }

    public bool RestartAsAdministrator()
    {
        try
        {
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath))
            {
                return false;
            }

            var startInfo = new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            };

            Process.Start(startInfo);
            return true;
        }
        catch (Win32Exception)
        {
            // User declined UAC prompt or elevation failed.
            return false;
        }
        catch
        {
            return false;
        }
    }

    public Task<CleanupSummaryReport> ExecuteAsync(
        IEnumerable<CleanupItem> items,
        bool dryRun,
        bool useRecycleBin,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        var itemList = items?.ToList() ?? new List<CleanupItem>();
        return Task.Run(() => ExecuteCore(itemList, dryRun, useRecycleBin, progress, ct), ct);
    }

    private CleanupSummaryReport ExecuteCore(
        List<CleanupItem> items,
        bool dryRun,
        bool useRecycleBin,
        IProgress<string>? progress,
        CancellationToken ct)
    {
        var results = new List<CleanupExecutionResult>(items.Count);
        var modeLabel = dryRun ? "模拟预览 (Dry-Run)" : (useRecycleBin ? "移入回收站" : "永久删除");

        for (var i = 0; i < items.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var item = items[i];
            progress?.Report($"[{modeLabel}] ({i + 1}/{items.Count}) 正在处理：{item.Name}");

            var result = ExecuteSingleItem(item, dryRun, useRecycleBin, ct);
            results.Add(result);
        }

        long totalBytes = results.Sum(r => r.BytesFreed);
        int totalFiles = results.Sum(r => r.FilesDeleted);
        int succeeded = results.Count(r => r.Success);
        int failedOrSkipped = results.Count(r => !r.Success);

        var timestamp = DateTime.Now;
        var logPath = WriteExecutionLog(timestamp, dryRun, useRecycleBin, totalBytes, totalFiles, succeeded, failedOrSkipped, results);

        progress?.Report(dryRun
            ? $"模拟预览完成：预计可释放 {SizeFormatter.Format(totalBytes)}（{totalFiles:N0} 个文件）。"
            : $"清理执行完成：共释放 {SizeFormatter.Format(totalBytes)}（{totalFiles:N0} 个文件）。");

        return new CleanupSummaryReport
        {
            Timestamp = timestamp,
            WasDryRun = dryRun,
            UsedRecycleBin = useRecycleBin,
            TotalBytesFreed = totalBytes,
            TotalFilesDeleted = totalFiles,
            SucceededItems = succeeded,
            FailedOrSkippedItems = failedOrSkipped,
            Details = results,
            LogFilePath = logPath
        };
    }

    private CleanupExecutionResult ExecuteSingleItem(
        CleanupItem item,
        bool dryRun,
        bool useRecycleBin,
        CancellationToken ct)
    {
        // Defense-in-depth: NEVER execute Protected or OpenLocationOnly items
        if (item.Tier == SafetyTier.Protected || item.ActionKind == CleanupActionKind.OpenLocationOnly)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = false,
                WasDryRun = dryRun,
                Message = "安全策略拦截：受保护区域或仅指引项禁止自动清理。"
            };
        }

        if (item.RequiresAdmin && !IsAdministrator && !dryRun)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = false,
                WasDryRun = false,
                Message = "需要管理员权限，请点击「以管理员重启」后再执行此项。"
            };
        }

        try
        {
            return item.ActionKind switch
            {
                CleanupActionKind.DeleteDirectoryContents => ExecuteDeleteDirectoryContents(item, dryRun, useRecycleBin, deleteRootToo: false, ct),
                CleanupActionKind.DeleteDirectory => ExecuteDeleteDirectoryContents(item, dryRun, useRecycleBin, deleteRootToo: true, ct),
                CleanupActionKind.DeleteMatchingFiles => ExecuteDeleteMatchingFiles(item, dryRun, useRecycleBin, ct),
                CleanupActionKind.EmptyRecycleBin => ExecuteEmptyRecycleBin(item, dryRun),
                CleanupActionKind.RunCommand => ExecuteCommandItem(item, dryRun, ct),
                _ => new CleanupExecutionResult
                {
                    ItemId = item.Id,
                    ItemName = item.Name,
                    Success = false,
                    WasDryRun = dryRun,
                    Message = $"不支持的清理动作：{item.ActionKind}"
                }
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = false,
                WasDryRun = dryRun,
                Message = $"执行异常：{ex.Message}"
            };
        }
    }

    private CleanupExecutionResult ExecuteDeleteDirectoryContents(
        CleanupItem item,
        bool dryRun,
        bool useRecycleBin,
        bool deleteRootToo,
        CancellationToken ct)
    {
        long bytesFreed = 0;
        int filesDeleted = 0;
        int skippedLocked = 0;
        int blockedTargets = 0;

        foreach (var targetPath in item.TargetPaths)
        {
            ct.ThrowIfCancellationRequested();

            if (IsProtectedPath(targetPath))
            {
                blockedTargets++;
                continue;
            }

            if (!Directory.Exists(targetPath))
            {
                continue;
            }

            if (FastDiskScanner.IsReparsePoint(targetPath))
            {
                skippedLocked++;
                continue;
            }

            if (dryRun)
            {
                var scanner = new FastDiskScanner();
                var (bytes, count) = scanner.MeasureDirectory(targetPath, ct);
                bytesFreed += bytes;
                filesDeleted += (int)Math.Min(int.MaxValue, count);
                continue;
            }

            DeleteContentsRecursive(
                targetPath,
                useRecycleBin,
                ref bytesFreed,
                ref filesDeleted,
                ref skippedLocked,
                ct);

            if (deleteRootToo)
            {
                TryDeleteEmptyDirectory(targetPath, useRecycleBin, ref skippedLocked);
            }
        }

        if (blockedTargets > 0 && filesDeleted == 0 && bytesFreed == 0)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = false,
                WasDryRun = dryRun,
                Message = "目标路径命中安全保护白名单，已拒绝清理。"
            };
        }

        var msg = dryRun
            ? $"模拟预览：将清理 {filesDeleted:N0} 个文件，预计释放 {SizeFormatter.Format(bytesFreed)}。"
            : skippedLocked > 0
                ? $"已清理 {filesDeleted:N0} 个文件（释放 {SizeFormatter.Format(bytesFreed)}），跳过 {skippedLocked} 个被占用项。"
                : $"已清理 {filesDeleted:N0} 个文件，释放 {SizeFormatter.Format(bytesFreed)}。";

        return new CleanupExecutionResult
        {
            ItemId = item.Id,
            ItemName = item.Name,
            Success = true,
            BytesFreed = bytesFreed,
            FilesDeleted = filesDeleted,
            SkippedLockedCount = skippedLocked,
            WasDryRun = dryRun,
            Message = msg
        };
    }

    private CleanupExecutionResult ExecuteDeleteMatchingFiles(
        CleanupItem item,
        bool dryRun,
        bool useRecycleBin,
        CancellationToken ct)
    {
        long bytesFreed = 0;
        int filesDeleted = 0;
        int skippedLocked = 0;
        int blockedTargets = 0;

        var patterns = item.FilePatterns
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (patterns.Length == 0)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = false,
                WasDryRun = dryRun,
                Message = "未配置匹配文件规则。"
            };
        }

        foreach (var dir in item.TargetPaths)
        {
            ct.ThrowIfCancellationRequested();

            if (IsProtectedPath(dir))
            {
                blockedTargets++;
                continue;
            }

            if (!Directory.Exists(dir) || FastDiskScanner.IsReparsePoint(dir))
            {
                continue;
            }

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                skippedLocked++;
                continue;
            }

            foreach (var filePath in files)
            {
                ct.ThrowIfCancellationRequested();

                var fileName = Path.GetFileName(filePath);
                if (!patterns.Any(p => FileSystemName.MatchesSimpleExpression(p, fileName, ignoreCase: true)))
                {
                    continue;
                }

                if (IsProtectedPath(filePath) || FastDiskScanner.IsReparsePoint(filePath))
                {
                    continue;
                }

                var fileSize = FastDiskScanner.MeasureSingleFile(filePath);

                if (dryRun)
                {
                    bytesFreed += fileSize;
                    filesDeleted++;
                    continue;
                }

                if (TryDeleteFile(filePath, useRecycleBin))
                {
                    bytesFreed += fileSize;
                    filesDeleted++;
                }
                else
                {
                    skippedLocked++;
                }
            }
        }

        if (blockedTargets > 0 && filesDeleted == 0 && bytesFreed == 0)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = false,
                WasDryRun = dryRun,
                Message = "目标目录命中安全保护白名单，已拒绝清理。"
            };
        }

        var msg = dryRun
            ? $"模拟预览：匹配 {filesDeleted:N0} 个文件，预计释放 {SizeFormatter.Format(bytesFreed)}。"
            : skippedLocked > 0
                ? $"已清理 {filesDeleted:N0} 个匹配文件（释放 {SizeFormatter.Format(bytesFreed)}），跳过 {skippedLocked} 个被占用项。"
                : $"已清理 {filesDeleted:N0} 个匹配文件，释放 {SizeFormatter.Format(bytesFreed)}。";

        return new CleanupExecutionResult
        {
            ItemId = item.Id,
            ItemName = item.Name,
            Success = true,
            BytesFreed = bytesFreed,
            FilesDeleted = filesDeleted,
            SkippedLockedCount = skippedLocked,
            WasDryRun = dryRun,
            Message = msg
        };
    }

    private CleanupExecutionResult ExecuteEmptyRecycleBin(CleanupItem item, bool dryRun)
    {
        var scanner = new FastDiskScanner();
        var (bytes, count) = scanner.MeasureRecycleBin();

        if (dryRun)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = true,
                BytesFreed = bytes,
                FilesDeleted = (int)Math.Min(int.MaxValue, count),
                WasDryRun = true,
                Message = $"模拟预览：回收站内共有 {count:N0} 项，预计释放 {SizeFormatter.Format(bytes)}。"
            };
        }

        if (bytes == 0 && count == 0)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = true,
                BytesFreed = 0,
                FilesDeleted = 0,
                WasDryRun = false,
                Message = "回收站已为空，无需清理。"
            };
        }

        var hr = SHEmptyRecycleBinW(
            IntPtr.Zero,
            null,
            SherbNoConfirmation | SherbNoProgressUi | SherbNoSound);

        // E_UNEXPECTED (0x8000FFFF) can be returned if Recycle Bin became empty concurrently.
        var ok = hr == 0 || unchecked((uint)hr) == 0x8000FFFF;
        var (afterBytes, _) = scanner.MeasureRecycleBin();
        var actualFreed = Math.Max(0, bytes - afterBytes);

        return new CleanupExecutionResult
        {
            ItemId = item.Id,
            ItemName = item.Name,
            Success = ok,
            BytesFreed = ok ? actualFreed : 0,
            FilesDeleted = ok ? (int)Math.Min(int.MaxValue, count) : 0,
            WasDryRun = false,
            Message = ok
                ? $"已清空回收站，释放 {SizeFormatter.Format(actualFreed)}。"
                : $"清空回收站失败 (HRESULT: 0x{hr:X8})。"
        };
    }

    private CleanupExecutionResult ExecuteCommandItem(CleanupItem item, bool dryRun, CancellationToken ct)
    {
        var fileName = item.CommandFileName?.Trim() ?? string.Empty;
        var arguments = item.CommandArguments?.Trim() ?? string.Empty;

        if (string.IsNullOrEmpty(fileName) || !AllowedCommandBinaries.Contains(fileName))
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = false,
                WasDryRun = dryRun,
                Message = $"命令不在允许执行白名单内：{fileName}"
            };
        }

        if (dryRun)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = true,
                BytesFreed = item.SizeBytes,
                FilesDeleted = item.SizeBytes > 0 ? 1 : 0,
                WasDryRun = true,
                Message = $"模拟预览：将执行命令 `{fileName} {arguments}`，预计释放 {SizeFormatter.Format(item.SizeBytes)}。"
            };
        }

        var beforeBytes = MeasureCommandTargetSize(item);

        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var proc = Process.Start(startInfo);
        if (proc is null)
        {
            return new CleanupExecutionResult
            {
                ItemId = item.Id,
                ItemName = item.Name,
                Success = false,
                WasDryRun = false,
                Message = $"无法启动命令进程：{fileName}"
            };
        }

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = proc.StandardError.ReadToEndAsync(ct);

        try
        {
            proc.WaitForExitAsync(ct).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore kill failure.
            }
            throw;
        }

        var stdout = SafeGetTaskResult(stdoutTask);
        var stderr = SafeGetTaskResult(stderrTask);
        var afterBytes = MeasureCommandTargetSize(item);
        var freed = Math.Max(0, beforeBytes - afterBytes);

        var success = proc.ExitCode == 0;
        var detail = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
        var singleLine = CollapseSnippet(detail, 140);

        return new CleanupExecutionResult
        {
            ItemId = item.Id,
            ItemName = item.Name,
            Success = success,
            BytesFreed = freed,
            FilesDeleted = success && freed > 0 ? 1 : 0,
            WasDryRun = false,
            Message = success
                ? (freed > 0
                    ? $"命令执行成功，释放 {SizeFormatter.Format(freed)}。"
                    : $"命令执行成功（退出码 0）。{(string.IsNullOrEmpty(singleLine) ? string.Empty : " " + singleLine)}")
                : $"命令执行失败（退出码 {proc.ExitCode}）：{singleLine}"
        };
    }

    private static long MeasureCommandTargetSize(CleanupItem item)
    {
        if (item.Id is "hiberfil-off" or "hiberfil-reduced")
        {
            return FastDiskScanner.MeasureSingleFile(@"C:\hiberfil.sys");
        }

        if (item.Id == "pnpm-store-prune")
        {
            var path = item.TargetPaths.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
            {
                return new FastDiskScanner().MeasureDirectory(path).Bytes;
            }
        }

        return 0;
    }

    private void DeleteContentsRecursive(
        string directoryPath,
        bool useRecycleBin,
        ref long bytesFreed,
        ref int filesDeleted,
        ref int skippedLocked,
        CancellationToken ct)
    {
        if (IsProtectedPath(directoryPath) || FastDiskScanner.IsReparsePoint(directoryPath))
        {
            return;
        }

        IEnumerable<string> entries;
        try
        {
            entries = Directory.EnumerateFileSystemEntries(directoryPath, "*", SearchOption.TopDirectoryOnly);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            skippedLocked++;
            return;
        }

        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();

            if (IsProtectedPath(entry))
            {
                continue;
            }

            FileAttributes attrs;
            try
            {
                attrs = File.GetAttributes(entry);
            }
            catch
            {
                skippedLocked++;
                continue;
            }

            // Never recurse into NTFS junctions / symlinks
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                continue;
            }

            if ((attrs & FileAttributes.Directory) != 0)
            {
                DeleteContentsRecursive(entry, useRecycleBin, ref bytesFreed, ref filesDeleted, ref skippedLocked, ct);
                TryDeleteEmptyDirectory(entry, useRecycleBin, ref skippedLocked);
            }
            else
            {
                var size = FastDiskScanner.MeasureSingleFile(entry);
                if (TryDeleteFile(entry, useRecycleBin))
                {
                    bytesFreed += size;
                    filesDeleted++;
                }
                else
                {
                    skippedLocked++;
                }
            }
        }
    }

    private static bool TryDeleteFile(string filePath, bool useRecycleBin)
    {
        try
        {
            if (useRecycleBin)
            {
                if (SendToRecycleBin(filePath))
                {
                    return !File.Exists(filePath);
                }
                return false;
            }

            var attrs = File.GetAttributes(filePath);
            if ((attrs & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System)) != 0)
            {
                File.SetAttributes(filePath, FileAttributes.Normal);
            }

            File.Delete(filePath);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static void TryDeleteEmptyDirectory(string dirPath, bool useRecycleBin, ref int skippedLocked)
    {
        try
        {
            if (!Directory.Exists(dirPath))
            {
                return;
            }

            // Only remove if empty so partially locked directories remain intact without failing whole folder
            if (Directory.EnumerateFileSystemEntries(dirPath).Any())
            {
                return;
            }

            if (useRecycleBin)
            {
                if (!SendToRecycleBin(dirPath) && Directory.Exists(dirPath))
                {
                    Directory.Delete(dirPath, recursive: false);
                }
            }
            else
            {
                Directory.Delete(dirPath, recursive: false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            skippedLocked++;
        }
        catch
        {
            // Ignore cleanup errors for empty directories.
        }
    }

    private static bool SendToRecycleBin(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var pFrom = Marshal.StringToHGlobalUni(fullPath + "\0");
        try
        {
            const ushort flags = FofAllowUndo | FofNoConfirmation | FofNoErrorUi | FofSilent;
            if (IntPtr.Size == 8)
            {
                var op64 = new SHFILEOPSTRUCT64
                {
                    hwnd = IntPtr.Zero,
                    wFunc = FoDelete,
                    pFrom = pFrom,
                    pTo = IntPtr.Zero,
                    fFlags = flags
                };
                var res = SHFileOperationW64(ref op64);
                return res == 0 && !op64.fAnyOperationsAborted;
            }
            else
            {
                var op32 = new SHFILEOPSTRUCT32
                {
                    hwnd = IntPtr.Zero,
                    wFunc = FoDelete,
                    pFrom = pFrom,
                    pTo = IntPtr.Zero,
                    fFlags = flags
                };
                var res = SHFileOperationW32(ref op32);
                return res == 0 && !op32.fAnyOperationsAborted;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pFrom);
        }
    }

    private string? WriteExecutionLog(
        DateTime timestamp,
        bool dryRun,
        bool useRecycleBin,
        long totalBytes,
        int totalFiles,
        int succeeded,
        int failedOrSkipped,
        List<CleanupExecutionResult> results)
    {
        try
        {
            Directory.CreateDirectory(LogDirectory);
            var baseName = $"cleanup_{timestamp:yyyyMMdd_HHmmss}";
            var logPath = Path.Combine(LogDirectory, baseName + ".log");
            if (File.Exists(logPath))
            {
                logPath = Path.Combine(LogDirectory, $"{baseName}_{timestamp:fff}.log");
            }

            var sb = new StringBuilder();
            sb.AppendLine("============================================================");
            sb.AppendLine("C盘智能清洁助手 (CDriveCleaner) 清理报告");
            sb.AppendLine($"执行时间: {timestamp:yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine($"执行模式: {(dryRun ? "模拟预览 (Dry-Run)" : "正式执行")}");
            sb.AppendLine($"删除方式: {(useRecycleBin ? "优先移入回收站" : "永久删除")}");
            sb.AppendLine($"权限状态: {(IsAdministrator ? "管理员模式" : "标准用户权限")}");
            sb.AppendLine($"汇总结果: 成功 {succeeded} 项 | 跳过/失败 {failedOrSkipped} 项 | 共处理 {totalFiles:N0} 个文件 | 释放 {SizeFormatter.Format(totalBytes)}");
            sb.AppendLine("============================================================");
            sb.AppendLine();

            foreach (var r in results)
            {
                sb.AppendLine($"[{(r.Success ? "OK" : "SKIP/FAIL")}] {r.ItemName} ({r.ItemId})");
                sb.AppendLine($"    释放空间: {r.FormattedFreed} | 文件数: {r.FilesDeleted} | 占用跳过: {r.SkippedLockedCount}");
                sb.AppendLine($"    详情: {r.Message}");
            }

            File.WriteAllText(logPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            return logPath;
        }
        catch
        {
            return null;
        }
    }

    private static string NormalizePathForCheck(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var trimmed = path.Trim().Trim('"');
        trimmed = FastDiskScanner.StripExtendedPrefix(trimmed);
        if (trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':')
        {
            trimmed += @"\";
        }

        var full = Path.GetFullPath(trimmed);

        var root = Path.GetPathRoot(full);
        if (!string.IsNullOrEmpty(root) &&
            string.Equals(full.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            return root;
        }

        return full.TrimEnd('\\', '/');
    }

    private static bool IsSameOrSubPath(string candidate, string basePath)
    {
        if (string.Equals(candidate, basePath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (candidate.Length > basePath.Length &&
            candidate.StartsWith(basePath, StringComparison.OrdinalIgnoreCase) &&
            candidate[basePath.Length] == '\\')
        {
            return true;
        }

        return false;
    }

    private static bool IsProtectedUserProfilePath(string normalized)
    {
        // Match C:\Users\<user> and critical roots/subtrees inside any user profile
        const string usersPrefix = @"C:\Users\";
        if (!normalized.StartsWith(usersPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var rest = normalized[usersPrefix.Length..];
        var parts = rest.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return true;
        }

        // C:\Users\<user>
        if (parts.Length == 1)
        {
            return true;
        }

        // C:\Users\<user>\AppData, AppData\Local, AppData\Roaming, AppData\LocalLow
        if (parts[1].Equals("AppData", StringComparison.OrdinalIgnoreCase))
        {
            if (parts.Length == 2)
            {
                return true;
            }

            if (parts.Length == 3 &&
                (parts[2].Equals("Local", StringComparison.OrdinalIgnoreCase) ||
                 parts[2].Equals("Roaming", StringComparison.OrdinalIgnoreCase) ||
                 parts[2].Equals("LocalLow", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            // C:\Users\<user>\AppData\Roaming\Code (ancestor of Code\User) and Code\User\...
            if (parts.Length >= 4 &&
                parts[2].Equals("Roaming", StringComparison.OrdinalIgnoreCase) &&
                parts[3].Equals("Code", StringComparison.OrdinalIgnoreCase))
            {
                if (parts.Length == 4)
                {
                    return true;
                }

                if (parts[4].Equals("User", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        // C:\Users\<user>\Documents, Desktop, OneDrive (and OneDrive - ...)
        if (parts[1].Equals("Documents", StringComparison.OrdinalIgnoreCase) ||
            parts[1].Equals("Desktop", StringComparison.OrdinalIgnoreCase) ||
            parts[1].Equals("OneDrive", StringComparison.OrdinalIgnoreCase) ||
            parts[1].StartsWith("OneDrive ", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static string SafeGetTaskResult(Task<string> task)
    {
        try
        {
            return task.GetAwaiter().GetResult();
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string CollapseSnippet(string text, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        var cleaned = string.Join(
            " ",
            text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim()));

        return cleaned.Length <= maxLength ? cleaned : cleaned[..maxLength] + "...";
    }

    #region Win32 Interop

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEOPSTRUCT64
    {
        public IntPtr hwnd;
        public uint wFunc;
        public IntPtr pFrom;
        public IntPtr pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public IntPtr lpszProgressTitle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 1)]
    private struct SHFILEOPSTRUCT32
    {
        public IntPtr hwnd;
        public uint wFunc;
        public IntPtr pFrom;
        public IntPtr pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public IntPtr lpszProgressTitle;
    }

    [DllImport("shell32.dll", EntryPoint = "SHFileOperationW", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperationW64(ref SHFILEOPSTRUCT64 lpFileOp);

    [DllImport("shell32.dll", EntryPoint = "SHFileOperationW", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperationW32(ref SHFILEOPSTRUCT32 lpFileOp);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHEmptyRecycleBinW(
        IntPtr hwnd,
        string? pszRootPath,
        uint dwFlags);

    #endregion
}

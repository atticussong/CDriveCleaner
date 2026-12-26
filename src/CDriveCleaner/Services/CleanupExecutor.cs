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

    // Recycle Bin thresholds & batch limits to prevent Explorer/Shell freezes
    internal const long RecycleBinMaxFileSizeBytes = 256L * 1024 * 1024; // 256 MB
    private const int RecycleBinBatchMaxFiles = 128;
    private const int RecycleBinBatchMaxChars = 28_000;

    // Cooperative pacing to prevent SSD TRIM / NTFS MFT lock saturation
    private const int PacingYieldEveryNFiles = 64;
    private const long LargeFilePacingThresholdBytes = 64L * 1024 * 1024;
    private const long HugeFilePacingThresholdBytes = 256L * 1024 * 1024;
    private const int ProgressReportIntervalMs = 150;

    private const uint FoDelete = 0x0003;
    private const ushort FofSilent = 0x0004;
    private const ushort FofNoConfirmation = 0x0010;
    private const ushort FofAllowUndo = 0x0040;
    private const ushort FofNoErrorUi = 0x0400;

    private const uint SherbNoConfirmation = 0x00000001;
    private const uint SherbNoProgressUi = 0x00000002;
    private const uint SherbNoSound = 0x00000004;

    private const uint FileAttributeReadOnly = 0x0001;
    private const uint FileAttributeHidden = 0x0002;
    private const uint FileAttributeSystem = 0x0004;
    private const uint FileAttributeDirectory = 0x0010;
    private const uint FileAttributeNormal = 0x0080;
    private const uint FileAttributeReparsePoint = 0x0400;
    private const uint RestrictedAttributesMask = FileAttributeReadOnly | FileAttributeHidden | FileAttributeSystem;
    private const uint FindFirstExLargeFetch = 0x00000002;
    private static readonly IntPtr InvalidHandleValue = new(-1);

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
        var tcs = new TaskCompletionSource<CleanupSummaryReport>(TaskCreationOptions.RunContinuationsAsynchronously);

        // Dedicated background-I/O thread:
        // - Uses STA when Recycle Bin COM/Shell APIs might be invoked (avoids MTA cross-apartment marshaling stalls)
        // - Enters THREAD_MODE_BACKGROUND_BEGIN so Windows sets Disk I/O priority to VeryLow and CPU priority to Idle
        // - Never blocks ThreadPool or freezes foreground applications
        var worker = new Thread(() =>
        {
            using var bgIo = new BackgroundIoScope();
            try
            {
                var report = ExecuteCore(itemList, dryRun, useRecycleBin, progress, ct);
                tcs.TrySetResult(report);
            }
            catch (OperationCanceledException oce)
            {
                tcs.TrySetCanceled(oce.CancellationToken);
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        })
        {
            IsBackground = true,
            Name = "CDriveCleaner.BackgroundCleanup",
            Priority = ThreadPriority.BelowNormal
        };

        if (OperatingSystem.IsWindows())
        {
            worker.SetApartmentState(useRecycleBin && !dryRun ? ApartmentState.STA : ApartmentState.MTA);
        }

        worker.Start();
        return tcs.Task;
    }

    private CleanupSummaryReport ExecuteCore(
        List<CleanupItem> items,
        bool dryRun,
        bool useRecycleBin,
        IProgress<string>? progress,
        CancellationToken ct)
    {
        var overallSw = Stopwatch.StartNew();
        var results = new List<CleanupExecutionResult>(items.Count);
        var modeLabel = dryRun
            ? "模拟预览 (Dry-Run)"
            : (useRecycleBin ? "批量移入回收站" : "极速后台直删");

        var tracker = new LiveProgressTracker(modeLabel, items.Count, progress);

        for (var i = 0; i < items.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var item = items[i];
            tracker.BeginItem(i + 1, item.Name);

            var result = ExecuteSingleItem(item, dryRun, useRecycleBin, tracker, ct);
            results.Add(result);
        }

        overallSw.Stop();

        long totalBytes = results.Sum(r => r.BytesFreed);
        int totalFiles = results.Sum(r => r.FilesDeleted);
        int succeeded = results.Count(r => r.Success);
        int failedOrSkipped = results.Count(r => !r.Success);

        var timestamp = DateTime.Now;
        var logPath = WriteExecutionLog(
            timestamp,
            dryRun,
            useRecycleBin,
            totalBytes,
            totalFiles,
            succeeded,
            failedOrSkipped,
            overallSw.Elapsed.TotalSeconds,
            results);

        progress?.Report(dryRun
            ? $"模拟预览完成：预计可释放 {SizeFormatter.Format(totalBytes)}（{totalFiles:N0} 个文件，耗时 {overallSw.Elapsed.TotalSeconds:F1}s）。"
            : $"清理完成：共释放 {SizeFormatter.Format(totalBytes)}（{totalFiles:N0} 个文件，耗时 {overallSw.Elapsed.TotalSeconds:F1}s）。");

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
        LiveProgressTracker tracker,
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
                CleanupActionKind.DeleteDirectoryContents => ExecuteDeleteDirectoryContents(item, dryRun, useRecycleBin, deleteRootToo: false, tracker, ct),
                CleanupActionKind.DeleteDirectory => ExecuteDeleteDirectoryContents(item, dryRun, useRecycleBin, deleteRootToo: true, tracker, ct),
                CleanupActionKind.DeleteMatchingFiles => ExecuteDeleteMatchingFiles(item, dryRun, useRecycleBin, tracker, ct),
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
        LiveProgressTracker tracker,
        CancellationToken ct)
    {
        long bytesFreed = 0;
        int filesDeleted = 0;
        int skippedLocked = 0;
        int directDeletedLargeFiles = 0;
        int blockedTargets = 0;

        foreach (var targetPath in item.TargetPaths)
        {
            ct.ThrowIfCancellationRequested();

            // Security check ONCE on target root (and IsProtectedPath already blocks all ancestors of protected subtrees)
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
                tracker.ReportDelta(count, bytes);
                continue;
            }

            DeleteDirectoryTreeFast(
                targetPath,
                deleteRootToo,
                useRecycleBin,
                tracker,
                ref bytesFreed,
                ref filesDeleted,
                ref skippedLocked,
                ref directDeletedLargeFiles,
                ct);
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

        string msg;
        if (dryRun)
        {
            msg = $"模拟预览：将清理 {filesDeleted:N0} 个文件，预计释放 {SizeFormatter.Format(bytesFreed)}。";
        }
        else
        {
            var sb = new StringBuilder();
            sb.Append($"已清理 {filesDeleted:N0} 个文件，释放 {SizeFormatter.Format(bytesFreed)}");
            if (directDeletedLargeFiles > 0)
            {
                sb.Append($"（含 {directDeletedLargeFiles} 个 >256MB 大文件自动直删防卡顿）");
            }
            if (skippedLocked > 0)
            {
                sb.Append($"，跳过 {skippedLocked} 个被占用项");
            }
            sb.Append('。');
            msg = sb.ToString();
        }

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
        LiveProgressTracker tracker,
        CancellationToken ct)
    {
        long bytesFreed = 0;
        int filesDeleted = 0;
        int skippedLocked = 0;
        int directDeletedLargeFiles = 0;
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

        var recycleBatch = useRecycleBin && !dryRun ? new List<FileDeleteCandidate>(RecycleBinBatchMaxFiles) : null;
        int recycleBatchChars = 0;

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

            var extDir = FastDiskScanner.ToExtendedPath(dir);
            var displayDir = FastDiskScanner.StripExtendedPrefix(extDir);
            var searchPattern = extDir.EndsWith('\\') ? extDir + "*" : extDir + @"\*";

            var handle = FindFirstFileExW(
                searchPattern,
                FindexInfoLevels.FindExInfoBasic,
                out var findData,
                FindexSearchOps.FindExSearchNameMatch,
                IntPtr.Zero,
                FindFirstExLargeFetch);

            if (handle == InvalidHandleValue)
            {
                skippedLocked++;
                continue;
            }

            try
            {
                do
                {
                    ct.ThrowIfCancellationRequested();

                    var name = findData.cFileName;
                    if (IsDotEntry(name))
                    {
                        continue;
                    }

                    if ((findData.dwFileAttributes & (FileAttributeDirectory | FileAttributeReparsePoint)) != 0)
                    {
                        continue;
                    }

                    if (!patterns.Any(p => FileSystemName.MatchesSimpleExpression(p, name, ignoreCase: true)))
                    {
                        continue;
                    }

                    var fileSize = GetFileSize(in findData);
                    var extFilePath = CombineExtended(extDir, name);
                    var normalFilePath = Path.Combine(displayDir, name);

                    if (dryRun)
                    {
                        bytesFreed += fileSize;
                        filesDeleted++;
                        tracker.ReportDelta(1, fileSize);
                        continue;
                    }

                    if (useRecycleBin
                        && fileSize <= RecycleBinMaxFileSizeBytes
                        && normalFilePath.Length < 255
                        && recycleBatch != null)
                    {
                        EnqueueRecycleCandidate(
                            recycleBatch,
                            ref recycleBatchChars,
                            new FileDeleteCandidate(normalFilePath, extFilePath, fileSize, findData.dwFileAttributes),
                            tracker,
                            ref bytesFreed,
                            ref filesDeleted,
                            ref skippedLocked,
                            ct);
                    }
                    else
                    {
                        if (useRecycleBin && fileSize > RecycleBinMaxFileSizeBytes)
                        {
                            directDeletedLargeFiles++;
                        }

                        if (TryDeleteFileDirectFast(extFilePath, findData.dwFileAttributes))
                        {
                            bytesFreed += fileSize;
                            filesDeleted++;
                            tracker.ReportDelta(1, fileSize);
                            PaceAfterDelete(filesDeleted, fileSize);
                        }
                        else
                        {
                            skippedLocked++;
                        }
                    }
                }
                while (FindNextFileW(handle, out findData));
            }
            finally
            {
                FindClose(handle);
            }
        }

        if (recycleBatch != null && recycleBatch.Count > 0)
        {
            FlushRecycleBatch(
                recycleBatch,
                ref recycleBatchChars,
                tracker,
                ref bytesFreed,
                ref filesDeleted,
                ref skippedLocked,
                ct);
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

        string msg;
        if (dryRun)
        {
            msg = $"模拟预览：匹配 {filesDeleted:N0} 个文件，预计释放 {SizeFormatter.Format(bytesFreed)}。";
        }
        else
        {
            var sb = new StringBuilder();
            sb.Append($"已清理 {filesDeleted:N0} 个匹配文件，释放 {SizeFormatter.Format(bytesFreed)}");
            if (directDeletedLargeFiles > 0)
            {
                sb.Append($"（含 {directDeletedLargeFiles} 个 >256MB 大文件自动直删防卡顿）");
            }
            if (skippedLocked > 0)
            {
                sb.Append($"，跳过 {skippedLocked} 个被占用项");
            }
            sb.Append('。');
            msg = sb.ToString();
        }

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

    /// <summary>
    /// High-speed, low-I/O-impact iterative Win32 directory tree cleaner.
    /// - Single-pass FindFirstFileExW (gets attributes & exact 64-bit size in 1 syscall)
    /// - Direct DeleteFileW / RemoveDirectoryW (no redundant GetAttributes / FileInfo calls)
    /// - Batched SHFileOperationW on STA when Recycle Bin is requested (128 paths/call -> 50-100x faster)
    /// - Automatically bypasses Recycle Bin for files > 256 MB to eliminate Explorer/quota stalls
    /// - Never sends empty folders to Recycle Bin; removes empty directories bottom-up via RemoveDirectoryW
    /// </summary>
    private void DeleteDirectoryTreeFast(
        string rootPath,
        bool deleteRootToo,
        bool useRecycleBin,
        LiveProgressTracker tracker,
        ref long bytesFreed,
        ref int filesDeleted,
        ref int skippedLocked,
        ref int directDeletedLargeFiles,
        CancellationToken ct)
    {
        var extRoot = FastDiskScanner.ToExtendedPath(rootPath);
        var traversalStack = new Stack<(string ExtDir, string NormalDir)>();
        var dirsToRemoveBottomUp = new List<(string ExtDir, uint Attrs)>();

        traversalStack.Push((extRoot, FastDiskScanner.StripExtendedPrefix(extRoot)));

        var recycleBatch = useRecycleBin ? new List<FileDeleteCandidate>(RecycleBinBatchMaxFiles) : null;
        int recycleBatchChars = 0;

        while (traversalStack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (currentExtDir, currentNormalDir) = traversalStack.Pop();

            var searchPattern = currentExtDir.EndsWith('\\') ? currentExtDir + "*" : currentExtDir + @"\*";
            var handle = FindFirstFileExW(
                searchPattern,
                FindexInfoLevels.FindExInfoBasic,
                out var findData,
                FindexSearchOps.FindExSearchNameMatch,
                IntPtr.Zero,
                FindFirstExLargeFetch);

            if (handle == InvalidHandleValue)
            {
                skippedLocked++;
                continue;
            }

            try
            {
                do
                {
                    ct.ThrowIfCancellationRequested();

                    var name = findData.cFileName;
                    if (IsDotEntry(name))
                    {
                        continue;
                    }

                    // Never recurse into or follow NTFS junctions / symlinks
                    if ((findData.dwFileAttributes & FileAttributeReparsePoint) != 0)
                    {
                        continue;
                    }

                    var childExt = CombineExtended(currentExtDir, name);

                    if ((findData.dwFileAttributes & FileAttributeDirectory) != 0)
                    {
                        var childNormal = Path.Combine(currentNormalDir, name);
                        traversalStack.Push((childExt, childNormal));
                        dirsToRemoveBottomUp.Add((childExt, findData.dwFileAttributes));
                    }
                    else
                    {
                        var fileSize = GetFileSize(in findData);

                        if (useRecycleBin && fileSize <= RecycleBinMaxFileSizeBytes && recycleBatch != null)
                        {
                            var childNormal = Path.Combine(currentNormalDir, name);
                            if (childNormal.Length < 255)
                            {
                                EnqueueRecycleCandidate(
                                    recycleBatch,
                                    ref recycleBatchChars,
                                    new FileDeleteCandidate(childNormal, childExt, fileSize, findData.dwFileAttributes),
                                    tracker,
                                    ref bytesFreed,
                                    ref filesDeleted,
                                    ref skippedLocked,
                                    ct);
                                continue;
                            }
                        }

                        if (useRecycleBin && fileSize > RecycleBinMaxFileSizeBytes)
                        {
                            directDeletedLargeFiles++;
                        }

                        if (TryDeleteFileDirectFast(childExt, findData.dwFileAttributes))
                        {
                            bytesFreed += fileSize;
                            filesDeleted++;
                            tracker.ReportDelta(1, fileSize);
                            PaceAfterDelete(filesDeleted, fileSize);
                        }
                        else
                        {
                            skippedLocked++;
                        }
                    }
                }
                while (FindNextFileW(handle, out findData));
            }
            finally
            {
                FindClose(handle);
            }
        }

        // Flush any remaining batched Recycle Bin files before removing empty directories
        if (recycleBatch != null && recycleBatch.Count > 0)
        {
            FlushRecycleBatch(
                recycleBatch,
                ref recycleBatchChars,
                tracker,
                ref bytesFreed,
                ref filesDeleted,
                ref skippedLocked,
                ct);
        }

        // Remove emptied subdirectories bottom-up (deepest first).
        // Empty folders are deleted directly via RemoveDirectoryW (no useless Recycle Bin pollution).
        for (var i = dirsToRemoveBottomUp.Count - 1; i >= 0; i--)
        {
            ct.ThrowIfCancellationRequested();
            var (subExt, subAttrs) = dirsToRemoveBottomUp[i];
            TryRemoveEmptyDirectoryFast(subExt, subAttrs);
            if ((i & 0x7F) == 0)
            {
                Thread.Yield();
            }
        }

        if (deleteRootToo)
        {
            if (!TryRemoveEmptyDirectoryFast(extRoot, FileAttributeReadOnly))
            {
                // Root might still contain skipped locked files; count only if it still exists and is empty
                if (Directory.Exists(rootPath))
                {
                    try
                    {
                        if (!Directory.EnumerateFileSystemEntries(rootPath).Any())
                        {
                            skippedLocked++;
                        }
                    }
                    catch
                    {
                        skippedLocked++;
                    }
                }
            }
        }
    }

    private static void EnqueueRecycleCandidate(
        List<FileDeleteCandidate> batch,
        ref int batchChars,
        FileDeleteCandidate candidate,
        LiveProgressTracker tracker,
        ref long bytesFreed,
        ref int filesDeleted,
        ref int skippedLocked,
        CancellationToken ct)
    {
        var pathChars = candidate.NormalPath.Length + 1;
        if (batch.Count >= RecycleBinBatchMaxFiles || (batch.Count > 0 && batchChars + pathChars > RecycleBinBatchMaxChars))
        {
            FlushRecycleBatch(batch, ref batchChars, tracker, ref bytesFreed, ref filesDeleted, ref skippedLocked, ct);
        }

        batch.Add(candidate);
        batchChars += pathChars;
    }

    private static void FlushRecycleBatch(
        List<FileDeleteCandidate> batch,
        ref int batchChars,
        LiveProgressTracker tracker,
        ref long bytesFreed,
        ref int filesDeleted,
        ref int skippedLocked,
        CancellationToken ct)
    {
        if (batch.Count == 0)
        {
            batchChars = 0;
            return;
        }

        ct.ThrowIfCancellationRequested();

        // Fast path: 1 batched SHFileOperationW call for up to 128 files!
        if (SendPathsBatchToRecycleBin(batch, 0, batch.Count))
        {
            long batchBytes = 0;
            int deleted = 0;
            foreach (var item in batch)
            {
                if (!File.Exists(item.ExtendedPath))
                {
                    batchBytes += item.SizeBytes;
                    deleted++;
                }
                else
                {
                    skippedLocked++;
                }
            }

            bytesFreed += batchBytes;
            filesDeleted += deleted;
            tracker.ReportDelta(deleted, batchBytes);
        }
        else
        {
            // Fallback: a file in the batch was locked or denied — binary-split to isolate locked files
            // while still deleting all unlocked neighbors in fast batches.
            RecycleWithBinarySplit(batch, 0, batch.Count, tracker, ref bytesFreed, ref filesDeleted, ref skippedLocked, ct);
        }

        batch.Clear();
        batchChars = 0;
        Thread.Sleep(1); // Gentle yield so Explorer processes the single batched notification smoothly
    }

    private static void RecycleWithBinarySplit(
        List<FileDeleteCandidate> batch,
        int offset,
        int count,
        LiveProgressTracker tracker,
        ref long bytesFreed,
        ref int filesDeleted,
        ref int skippedLocked,
        CancellationToken ct)
    {
        if (count <= 0)
        {
            return;
        }

        ct.ThrowIfCancellationRequested();

        if (count == 1)
        {
            var single = batch[offset];
            if (SendPathsBatchToRecycleBin(batch, offset, 1) && !File.Exists(single.ExtendedPath))
            {
                bytesFreed += single.SizeBytes;
                filesDeleted++;
                tracker.ReportDelta(1, single.SizeBytes);
            }
            else
            {
                skippedLocked++;
            }
            return;
        }

        var mid = count / 2;

        if (SendPathsBatchToRecycleBin(batch, offset, mid))
        {
            long leftBytes = 0;
            int leftDeleted = 0;
            for (var i = offset; i < offset + mid; i++)
            {
                if (!File.Exists(batch[i].ExtendedPath))
                {
                    leftBytes += batch[i].SizeBytes;
                    leftDeleted++;
                }
                else
                {
                    skippedLocked++;
                }
            }
            bytesFreed += leftBytes;
            filesDeleted += leftDeleted;
            tracker.ReportDelta(leftDeleted, leftBytes);
        }
        else
        {
            RecycleWithBinarySplit(batch, offset, mid, tracker, ref bytesFreed, ref filesDeleted, ref skippedLocked, ct);
        }

        var rightCount = count - mid;
        if (SendPathsBatchToRecycleBin(batch, offset + mid, rightCount))
        {
            long rightBytes = 0;
            int rightDeleted = 0;
            for (var i = offset + mid; i < offset + count; i++)
            {
                if (!File.Exists(batch[i].ExtendedPath))
                {
                    rightBytes += batch[i].SizeBytes;
                    rightDeleted++;
                }
                else
                {
                    skippedLocked++;
                }
            }
            bytesFreed += rightBytes;
            filesDeleted += rightDeleted;
            tracker.ReportDelta(rightDeleted, rightBytes);
        }
        else
        {
            RecycleWithBinarySplit(batch, offset + mid, rightCount, tracker, ref bytesFreed, ref filesDeleted, ref skippedLocked, ct);
        }
    }

    private static bool TryDeleteFileDirectFast(string extendedFilePath, uint knownAttributes)
    {
        if ((knownAttributes & RestrictedAttributesMask) != 0)
        {
            SetFileAttributesW(extendedFilePath, FileAttributeNormal);
        }

        if (DeleteFileW(extendedFilePath))
        {
            return true;
        }

        // Retry once after clearing attributes in case attributes changed concurrently
        SetFileAttributesW(extendedFilePath, FileAttributeNormal);
        return DeleteFileW(extendedFilePath);
    }

    private static bool TryRemoveEmptyDirectoryFast(string extendedDirPath, uint knownAttributes)
    {
        if ((knownAttributes & RestrictedAttributesMask) != 0)
        {
            SetFileAttributesW(extendedDirPath, FileAttributeNormal);
        }

        return RemoveDirectoryW(extendedDirPath);
    }

    private static void PaceAfterDelete(int totalDeletedSoFar, long fileSizeBytes)
    {
        if (fileSizeBytes >= HugeFilePacingThresholdBytes)
        {
            // Give SSD TRIM/Deallocate & NTFS journal a brief breathing window after multi-hundred-MB / GB deletes
            Thread.Sleep(15);
        }
        else if (fileSizeBytes >= LargeFilePacingThresholdBytes)
        {
            Thread.Sleep(4);
        }
        else if ((totalDeletedSoFar % PacingYieldEveryNFiles) == 0)
        {
            Thread.Sleep(1);
        }
    }

    private static bool SendPathsBatchToRecycleBin(List<FileDeleteCandidate> items, int offset, int count)
    {
        if (count <= 0)
        {
            return true;
        }

        var sb = new StringBuilder(count * 96);
        for (var i = offset; i < offset + count; i++)
        {
            sb.Append(items[i].NormalPath);
            sb.Append('\0');
        }
        sb.Append('\0');

        // StringToHGlobalUni stops at embedded NULs! We MUST copy raw UTF-16 chars including embedded NULs!
        var raw = sb.ToString().ToCharArray();
        var byteLen = raw.Length * sizeof(char);
        var pFrom = Marshal.AllocHGlobal(byteLen);
        try
        {
            Marshal.Copy(raw, 0, pFrom, raw.Length);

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

        try
        {
            proc.PriorityClass = ProcessPriorityClass.BelowNormal;
        }
        catch
        {
            // Ignore priority downgrade failures on protected system tools.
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

    private string? WriteExecutionLog(
        DateTime timestamp,
        bool dryRun,
        bool useRecycleBin,
        long totalBytes,
        int totalFiles,
        int succeeded,
        int failedOrSkipped,
        double elapsedSeconds,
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
            sb.AppendLine($"删除方式: {(useRecycleBin ? "批量移入回收站 (>256MB 自动直删)" : "极速后台直删 (低 I/O 优先级)")}");
            sb.AppendLine($"权限状态: {(IsAdministrator ? "管理员模式" : "标准用户权限")}");
            sb.AppendLine($"总耗时:   {elapsedSeconds:F2} 秒");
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
        const string usersPrefix = @"C:\Users\";
        if (!normalized.StartsWith(usersPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var rest = normalized[usersPrefix.Length..];
        var parts = rest.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length <= 1)
        {
            return true;
        }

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

        if (parts[1].Equals("Documents", StringComparison.OrdinalIgnoreCase) ||
            parts[1].Equals("Desktop", StringComparison.OrdinalIgnoreCase) ||
            parts[1].Equals("OneDrive", StringComparison.OrdinalIgnoreCase) ||
            parts[1].StartsWith("OneDrive ", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool IsDotEntry(string? name)
        => string.IsNullOrEmpty(name) || name == "." || name == "..";

    private static string CombineExtended(string parentExtended, string childName)
        => parentExtended.EndsWith('\\') ? parentExtended + childName : parentExtended + @"\" + childName;

    private static long GetFileSize(in WIN32_FIND_DATAW data)
        => ((long)data.nFileSizeHigh << 32) | data.nFileSizeLow;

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

    private readonly record struct FileDeleteCandidate(
        string NormalPath,
        string ExtendedPath,
        long SizeBytes,
        uint Attributes);

    private sealed class LiveProgressTracker
    {
        private readonly string _modeLabel;
        private readonly int _totalItems;
        private readonly IProgress<string>? _progress;
        private readonly Stopwatch _sw = Stopwatch.StartNew();
        private long _lastReportMs;
        private int _currentItemIndex;
        private string _currentItemName = string.Empty;
        private long _cumulativeFiles;
        private long _cumulativeBytes;

        public LiveProgressTracker(string modeLabel, int totalItems, IProgress<string>? progress)
        {
            _modeLabel = modeLabel;
            _totalItems = totalItems;
            _progress = progress;
        }

        public void BeginItem(int index, string name)
        {
            _currentItemIndex = index;
            _currentItemName = name;
            _lastReportMs = _sw.ElapsedMilliseconds;
            _progress?.Report($"[{_modeLabel}] ({index}/{_totalItems}) 正在处理：{name}");
        }

        public void ReportDelta(long files, long bytes)
        {
            _cumulativeFiles += files;
            _cumulativeBytes += bytes;

            if (_progress is null)
            {
                return;
            }

            var now = _sw.ElapsedMilliseconds;
            if (now - _lastReportMs < ProgressReportIntervalMs)
            {
                return;
            }

            _lastReportMs = now;
            var elapsedSec = Math.Max(0.1, now / 1000.0);
            var speedBytesPerSec = (long)(_cumulativeBytes / elapsedSec);
            _progress.Report(
                $"[{_modeLabel}] ({_currentItemIndex}/{_totalItems}) {_currentItemName} · 已处理 {_cumulativeFiles:N0} 文件 · 已释放 {SizeFormatter.Format(_cumulativeBytes)} ({SizeFormatter.Format(speedBytesPerSec)}/s)");
        }
    }

    #region Win32 Interop

    private enum FindexInfoLevels
    {
        FindExInfoStandard = 0,
        FindExInfoBasic = 1
    }

    private enum FindexSearchOps
    {
        FindExSearchNameMatch = 0
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_DATAW
    {
        public uint dwFileAttributes;
        public FILETIME ftCreationTime;
        public FILETIME ftLastAccessTime;
        public FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }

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

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstFileExW(
        string lpFileName,
        FindexInfoLevels fInfoLevelId,
        out WIN32_FIND_DATAW lpFindFileData,
        FindexSearchOps fSearchOp,
        IntPtr lpSearchFilter,
        uint dwAdditionalFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATAW lpFindFileData);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(IntPtr hFindFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileAttributesW(string lpFileName, uint dwFileAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteFileW(string lpFileName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RemoveDirectoryW(string lpPathName);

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

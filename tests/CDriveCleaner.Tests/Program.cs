using System.Diagnostics;
using System.IO;
using System.Text;
using CDriveCleaner.Models;
using CDriveCleaner.Services;

namespace CDriveCleaner.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;
    private static readonly List<string> Failures = new();

    private static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("============================================================");
        Console.WriteLine(" CDriveCleaner 自动化测试套件 (Zero External Dependencies)");
        Console.WriteLine("============================================================");

        var tmpRoot = Path.Combine(@"D:\CDriveCleaner\tests", "_tmp_test");

        try
        {
            CleanDirectorySafe(tmpRoot);
            Directory.CreateDirectory(tmpRoot);

            IDiskScanner scanner = new FastDiskScanner();
            var testLogDir = Path.Combine(tmpRoot, "test_logs");
            ICleanupExecutor executor = new CleanupExecutor(testLogDir);
            ICleanupRuleEngine ruleEngine = new CleanupRuleEngine(scanner);
            ISoftwareAuditService auditService = new SoftwareAuditService();

            RunSection("1. ProtectedPathGuard 路径防误删测试 (CRITICAL)", () =>
            {
                TestProtectedPathGuard(executor, tmpRoot);
            });

            RunSection("2. FastDiskScanner 扫描与磁盘统计测试", () =>
            {
                TestFastDiskScanner(scanner, tmpRoot);
            });

            await RunSectionAsync("3. CleanupExecutor 模拟预览(Dry-Run)与真实删除测试", async () =>
            {
                await TestCleanupExecutorAsync(executor, tmpRoot);
            });

            await RunSectionAsync("4. CleanupRuleEngine 与 SoftwareAuditService 冒烟测试", async () =>
            {
                await TestRuleEngineAndAuditAsync(ruleEngine, auditService);
            });

            await RunSectionAsync("5. 大文件与高频多文件低 I/O 清理性能及占用跳过测试", async () =>
            {
                await TestHighVolumeAndLockedDeletionAsync(executor, tmpRoot);
            });
        }
        finally
        {
            CleanDirectorySafe(tmpRoot);
        }

        Console.WriteLine();
        Console.WriteLine("============================================================");
        Console.WriteLine($"测试汇总: 通过 {_passed} 项, 失败 {_failed} 项");
        if (Failures.Count > 0)
        {
            Console.WriteLine("失败详情:");
            foreach (var f in Failures)
            {
                Console.WriteLine($"  [FAIL] {f}");
            }
        }
        Console.WriteLine("============================================================");

        return _failed == 0 ? 0 : 1;
    }

    private static void TestProtectedPathGuard(ICleanupExecutor executor, string tmpRoot)
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var mustBeProtected = new[]
        {
            @"C:\",
            @"D:\",
            @"C:\Windows",
            @"C:\Windows\",
            @"C:\Windows\System32",
            @"C:\Windows\SysWOW64",
            @"C:\Windows\WinSxS",
            @"C:\Windows\WinSxS\Temp",
            @"C:\Windows\Installer",
            @"C:\Windows\System32\DriverStore",
            @"C:\Program Files",
            @"C:\Program Files (x86)",
            @"C:\ProgramData",
            @"C:\ProgramData\Package Cache",
            @"C:\Users",
            userProfile,
            Path.Combine(userProfile, "AppData"),
            Path.Combine(userProfile, "AppData", "Local"),
            Path.Combine(userProfile, "AppData", "Roaming"),
            Path.Combine(userProfile, "AppData", "Roaming", "Code", "User"),
            Path.Combine(userProfile, "AppData", "Roaming", "Code", "User", "settings.json"),
            Path.Combine(userProfile, "Documents"),
            Path.Combine(userProfile, "Desktop"),
            Path.Combine(userProfile, "OneDrive"),
            @"c:\windows\winsxs\temp" // case-insensitive check
        };

        foreach (var path in mustBeProtected)
        {
            AssertTrue(
                executor.IsProtectedPath(path),
                $"应判定为受保护路径: {path}");
        }

        var mustBeAllowed = new[]
        {
            @"C:\Windows\Temp",
            Path.Combine(userProfile, "AppData", "Local", "Temp"),
            Path.Combine(userProfile, "AppData", "Local", "pip", "cache"),
            Path.Combine(userProfile, "AppData", "Roaming", "Code", "CachedExtensionVSIXs"),
            Path.Combine(tmpRoot, "allowed_dir")
        };

        foreach (var path in mustBeAllowed)
        {
            AssertFalse(
                executor.IsProtectedPath(path),
                $"应允许清理的合法缓存/测试路径: {path}");
        }
    }

    private static void TestFastDiskScanner(IDiskScanner scanner, string tmpRoot)
    {
        var scanDir = Path.Combine(tmpRoot, "scan_tree");
        var subDir = Path.Combine(scanDir, "nested", "deep");
        Directory.CreateDirectory(subDir);

        var file1 = Path.Combine(scanDir, "setup1.exe");
        var file2 = Path.Combine(scanDir, "installer.msi");
        var file3 = Path.Combine(scanDir, "readme.txt");
        var file4 = Path.Combine(subDir, "payload.bin");

        WriteExactBytes(file1, 1024);
        WriteExactBytes(file2, 2048);
        WriteExactBytes(file3, 512);
        WriteExactBytes(file4, 4096);

        var (dirBytes, dirFiles) = scanner.MeasureDirectory(scanDir);
        AssertEqual(1024L + 2048L + 512L + 4096L, dirBytes, "MeasureDirectory 返回精确总字节数");
        AssertEqual(4L, dirFiles, "MeasureDirectory 返回精确文件数");

        var (matchBytes, matchFiles) = scanner.MeasureMatchingFiles(scanDir, new[] { "*.exe", "*.msi" });
        AssertEqual(1024L + 2048L, matchBytes, "MeasureMatchingFiles 返回精确匹配字节数");
        AssertEqual(2L, matchFiles, "MeasureMatchingFiles 返回精确匹配文件数");

        var cDrive = scanner.GetDriveSummary(@"C:\");
        AssertTrue(cDrive.TotalBytes > 0, $"C 盘 TotalBytes > 0 (实际: {cDrive.FormattedTotal})");
        AssertTrue(cDrive.UsedBytes > 0, $"C 盘 UsedBytes > 0 (实际: {cDrive.FormattedUsed})");

        var dDrive = scanner.GetDriveSummary(@"D:\");
        AssertTrue(dDrive.TotalBytes > 0, $"D 盘 TotalBytes > 0 (实际: {dDrive.FormattedTotal})");
        AssertTrue(dDrive.FreeBytes >= 0, $"D 盘 FreeBytes >= 0 (实际: {dDrive.FormattedFree})");
    }

    private static async Task TestCleanupExecutorAsync(ICleanupExecutor executor, string tmpRoot)
    {
        var cleanTarget = Path.Combine(tmpRoot, "clean_target");
        var nestedDir = Path.Combine(cleanTarget, "sub");
        Directory.CreateDirectory(nestedDir);

        var f1 = Path.Combine(cleanTarget, "cache_a.tmp");
        var f2 = Path.Combine(nestedDir, "cache_b.tmp");
        WriteExactBytes(f1, 1500);
        WriteExactBytes(f2, 2500);
        const long expectedBytes = 4000;

        var safeItem = new CleanupItem
        {
            Id = "test-safe-clean",
            Name = "测试缓存目录",
            Category = "测试",
            Description = "合成测试缓存文件",
            Tier = SafetyTier.Safe,
            ActionKind = CleanupActionKind.DeleteDirectoryContents,
            TargetPaths = new List<string> { cleanTarget },
            SizeBytes = expectedBytes,
            FileCount = 2,
            ExistsOnSystem = true
        };
        safeItem.IsSelected = true;

        // 1) Dry-run test
        var dryReport = await executor.ExecuteAsync(new[] { safeItem }, dryRun: true, useRecycleBin: false);
        AssertTrue(dryReport.WasDryRun, "Dry-Run 报告 WasDryRun 应为 true");
        AssertEqual(expectedBytes, dryReport.TotalBytesFreed, "Dry-Run 报告释放字节数应等于目标总字节");
        AssertTrue(File.Exists(f1), "Dry-Run 后文件 cache_a.tmp 仍必须存在于磁盘");
        AssertTrue(File.Exists(f2), "Dry-Run 后文件 cache_b.tmp 仍必须存在于磁盘");

        // 2) Protected item refusal test (both Protected tier AND Safe tier pointing to protected path)
        var protectedSyntheticDir = Path.Combine(tmpRoot, "protected_synthetic");
        Directory.CreateDirectory(protectedSyntheticDir);
        var protectedFile = Path.Combine(protectedSyntheticDir, "important.dat");
        WriteExactBytes(protectedFile, 512);

        var protectedTierItem = new CleanupItem
        {
            Id = "test-protected-tier",
            Name = "强制传入的保护级项目",
            Category = "系统保护",
            Tier = SafetyTier.Protected,
            ActionKind = CleanupActionKind.DeleteDirectoryContents,
            TargetPaths = new List<string> { protectedSyntheticDir },
            SizeBytes = 512,
            FileCount = 1,
            ExistsOnSystem = true
        };

        var disguisedProtectedPathItem = new CleanupItem
        {
            Id = "test-disguised-winsxs",
            Name = "伪装成安全项的 WinSxS 路径",
            Category = "攻击测试",
            Tier = SafetyTier.Safe,
            ActionKind = CleanupActionKind.DeleteDirectoryContents,
            TargetPaths = new List<string> { @"C:\Windows\WinSxS" },
            SizeBytes = 1024,
            FileCount = 1,
            ExistsOnSystem = true
        };

        // 3) Real delete + refusal combined test
        var realReport = await executor.ExecuteAsync(
            new[] { safeItem, protectedTierItem, disguisedProtectedPathItem },
            dryRun: false,
            useRecycleBin: false);

        AssertFalse(realReport.WasDryRun, "真实清理报告 WasDryRun 应为 false");
        AssertFalse(File.Exists(f1), "真实清理后 cache_a.tmp 应被删除");
        AssertFalse(File.Exists(f2), "真实清理后 cache_b.tmp 应被删除");
        AssertTrue(realReport.TotalBytesFreed >= expectedBytes, $"真实清理释放字节数应 >= {expectedBytes} (实际: {realReport.TotalBytesFreed})");
        AssertTrue(!string.IsNullOrWhiteSpace(realReport.LogFilePath) && File.Exists(realReport.LogFilePath),
            $"清理日志文件应成功创建: {realReport.LogFilePath}");

        // Verify protected items were strictly refused
        AssertTrue(File.Exists(protectedFile), "SafetyTier.Protected 项即使直接传入 ExecuteAsync 也绝不能删除磁盘文件");
        var protResult = realReport.Details.FirstOrDefault(d => d.ItemId == "test-protected-tier");
        AssertTrue(protResult != null && !protResult.Success && protResult.BytesFreed == 0,
            "SafetyTier.Protected 项执行结果应被拒绝 (Success == false, BytesFreed == 0)");

        var winsxsResult = realReport.Details.FirstOrDefault(d => d.ItemId == "test-disguised-winsxs");
        AssertTrue(winsxsResult != null && !winsxsResult.Success && winsxsResult.BytesFreed == 0,
            "指向受保护路径 C:\\Windows\\WinSxS 的项目必须被底层拦截拒绝");
    }

    private static async Task TestRuleEngineAndAuditAsync(
        ICleanupRuleEngine ruleEngine,
        ISoftwareAuditService auditService)
    {
        var items = await ruleEngine.ScanAllRulesAsync();
        AssertTrue(items != null && items.Count > 0, $"ScanAllRulesAsync 返回非空规则列表 (共 {items?.Count ?? 0} 项)");

        if (items != null)
        {
            var safeCount = items.Count(i => i.Tier == SafetyTier.Safe);
            var cautionCount = items.Count(i => i.Tier == SafetyTier.Caution);
            var protectedCount = items.Count(i => i.Tier == SafetyTier.Protected);

            AssertTrue(safeCount > 0, $"规则列表包含 Safe 项 (共 {safeCount} 项)");
            AssertTrue(cautionCount > 0, $"规则列表包含 Caution 项 (共 {cautionCount} 项)");
            AssertTrue(protectedCount > 0, $"规则列表包含 Protected 项 (共 {protectedCount} 项)");

            var selectableProtected = items.Where(i => i.Tier == SafetyTier.Protected && i.CanSelect).ToList();
            AssertEqual(0, selectableProtected.Count, "绝不能有任何 Protected 项满足 CanSelect == true");

            foreach (var p in items.Where(i => i.Tier == SafetyTier.Protected))
            {
                p.IsSelected = true;
                AssertFalse(p.IsSelected, $"Protected 项 ({p.Id}) 尝试设置 IsSelected=true 后仍必须为 false");
            }
        }

        var (apps, services) = await auditService.ScanInstalledAsync();
        AssertTrue(apps != null && apps.Count > 0, $"SoftwareAuditService 扫描到已装软件 (共 {apps?.Count ?? 0} 款)");
        AssertTrue(services != null, $"SoftwareAuditService 返回后台服务列表 (共 {services?.Count ?? 0} 项)");

        if (apps != null && apps.Count >= 2)
        {
            bool sortedDesc = true;
            for (int i = 1; i < apps.Count; i++)
            {
                if (apps[i].EstimatedSizeBytes > apps[i - 1].EstimatedSizeBytes)
                {
                    sortedDesc = false;
                    break;
                }
            }
            AssertTrue(sortedDesc, "已装软件列表应按 EstimatedSizeBytes 降序排列");
        }
    }

    private static async Task TestHighVolumeAndLockedDeletionAsync(ICleanupExecutor executor, string tmpRoot)
    {
        var perfDir = Path.Combine(tmpRoot, "perf_bench");
        Directory.CreateDirectory(perfDir);

        // Create 500 small files across 10 nested dirs + 1 large 64 MB file + 1 locked file
        long expectedBytes = 0;
        var smallPayload = new byte[4096];
        for (int d = 0; d < 10; d++)
        {
            var sub = Path.Combine(perfDir, $"bucket_{d}", "nested");
            Directory.CreateDirectory(sub);
            for (int f = 0; f < 50; f++)
            {
                var fp = Path.Combine(sub, $"item_{f}.cache");
                File.WriteAllBytes(fp, smallPayload);
                expectedBytes += smallPayload.Length;
            }
        }

        // 64 MB synthetic large file
        var largeFile = Path.Combine(perfDir, "huge_shader.nvph");
        const long largeSize = 64L * 1024 * 1024;
        using (var fs = new FileStream(largeFile, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.SetLength(largeSize);
        }
        expectedBytes += largeSize;

        // 1 locked file held open with FileShare.None
        var lockedFile = Path.Combine(perfDir, "in_use.lock");
        using var lockStream = new FileStream(lockedFile, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        lockStream.Write(smallPayload, 0, smallPayload.Length);
        lockStream.Flush();

        var item = new CleanupItem
        {
            Id = "test-perf-bench",
            Name = "多文件+大文件+占用文件压测",
            Category = "性能测试",
            Tier = SafetyTier.Safe,
            ActionKind = CleanupActionKind.DeleteDirectoryContents,
            TargetPaths = new List<string> { perfDir },
            SizeBytes = expectedBytes + smallPayload.Length,
            FileCount = 502,
            ExistsOnSystem = true
        };

        var progressMessages = 0;
        var progress = new Progress<string>(_ => Interlocked.Increment(ref progressMessages));

        var sw = Stopwatch.StartNew();
        var report = await executor.ExecuteAsync(
            new[] { item },
            dryRun: false,
            useRecycleBin: false,
            progress: progress);
        sw.Stop();

        AssertTrue(report.SucceededItems == 1, $"高并发清理应成功完成 (耗时 {sw.Elapsed.TotalMilliseconds:F0} ms)");
        AssertEqual(501, report.TotalFilesDeleted, "应精确删除 500 个小文件 + 1 个 64 MB 大文件");
        AssertEqual(expectedBytes, report.TotalBytesFreed, "应精确统计释放字节数");
        AssertFalse(File.Exists(largeFile), "64 MB 大文件应已彻底删除");
        AssertTrue(File.Exists(lockedFile), "被占用文件应保留且不崩溃");
        AssertTrue(report.Details[0].SkippedLockedCount >= 1, $"应记录跳过的占用文件数 (实际: {report.Details[0].SkippedLockedCount})");
        AssertTrue(sw.Elapsed.TotalSeconds < 5.0, $"501 个文件 (含 64 MB 大文件) 低 I/O 清理应在 5 秒内完成 (实际: {sw.Elapsed.TotalSeconds:F2}s)");
        AssertTrue(progressMessages >= 1, $"应上报实时进度通知 (收到 {progressMessages} 次)");
    }

    private static void WriteExactBytes(string path, int count)
    {
        var data = new byte[count];
        for (int i = 0; i < count; i++) data[i] = (byte)(i % 251);
        File.WriteAllBytes(path, data);
    }

    private static void CleanDirectorySafe(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // Ignore best-effort cleanup errors
        }
    }

    private static void RunSection(string title, Action action)
    {
        Console.WriteLine();
        Console.WriteLine($"--- {title} ---");
        try
        {
            action();
        }
        catch (Exception ex)
        {
            RecordFailure($"{title} 抛出未捕获异常: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static async Task RunSectionAsync(string title, Func<Task> action)
    {
        Console.WriteLine();
        Console.WriteLine($"--- {title} ---");
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            RecordFailure($"{title} 抛出未捕获异常: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static void AssertTrue(bool condition, string description)
    {
        if (condition)
        {
            _passed++;
            Console.WriteLine($"  [PASS] {description}");
        }
        else
        {
            RecordFailure(description);
        }
    }

    private static void AssertFalse(bool condition, string description)
        => AssertTrue(!condition, description);

    private static void AssertEqual<T>(T expected, T actual, string description)
    {
        if (EqualityComparer<T>.Default.Equals(expected, actual))
        {
            _passed++;
            Console.WriteLine($"  [PASS] {description} ({actual})");
        }
        else
        {
            RecordFailure($"{description} — 期望: {expected}, 实际: {actual}");
        }
    }

    private static void RecordFailure(string message)
    {
        _failed++;
        Failures.Add(message);
        Console.WriteLine($"  [FAIL] {message}");
    }
}

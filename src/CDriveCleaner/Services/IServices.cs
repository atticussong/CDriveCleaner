using CDriveCleaner.Models;

namespace CDriveCleaner.Services;

public interface IDiskScanner
{
    DriveSummary GetDriveSummary(string driveRoot);
    List<DriveSummary> GetAllFixedDrives();
    (long Bytes, long FileCount) MeasureDirectory(string path, CancellationToken ct = default);
    (long Bytes, long FileCount) MeasureMatchingFiles(string directory, IEnumerable<string> patterns, CancellationToken ct = default);
    (long Bytes, long ItemCount) MeasureRecycleBin();
    Task<FullDiskScanResult> ScanFullDriveAsync(
        string rootPath,
        long largeFileThresholdBytes = 100L * 1024 * 1024,
        IProgress<string>? progress = null,
        CancellationToken ct = default);
}

public interface ICleanupRuleEngine
{
    Task<List<CleanupItem>> ScanAllRulesAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default);
}

public interface ICleanupExecutor
{
    bool IsAdministrator { get; }
    string LogDirectory { get; }
    bool IsProtectedPath(string path);
    bool RestartAsAdministrator();
    Task<CleanupSummaryReport> ExecuteAsync(
        IEnumerable<CleanupItem> items,
        bool dryRun,
        bool useRecycleBin,
        IProgress<string>? progress = null,
        CancellationToken ct = default);
}

public interface ISoftwareAuditService
{
    Task<(List<InstalledAppEntry> Apps, List<BackgroundServiceEntry> Services)> ScanInstalledAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default);
    bool LaunchUninstaller(InstalledAppEntry app, out string errorMessage);
    void OpenInExplorer(string path);
}

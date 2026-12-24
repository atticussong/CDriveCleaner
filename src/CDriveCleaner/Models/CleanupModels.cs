using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace CDriveCleaner.Models;

public enum SafetyTier
{
    Safe = 0,
    Caution = 1,
    Protected = 2
}

public enum CleanupActionKind
{
    DeleteDirectoryContents,
    DeleteDirectory,
    DeleteMatchingFiles,
    RunCommand,
    EmptyRecycleBin,
    OpenLocationOnly
}

public static class SizeFormatter
{
    public static string Format(long bytes)
    {
        if (bytes < 0) return "无法访问";
        if (bytes >= 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024 * 1024):N2} GB";
        if (bytes >= 1024L * 1024) return $"{bytes / (1024.0 * 1024):N1} MB";
        if (bytes >= 1024L) return $"{bytes / 1024.0:N0} KB";
        return $"{bytes} B";
    }
}

public sealed class DriveSummary
{
    public string DriveLetter { get; init; } = "C:";
    public string VolumeLabel { get; init; } = string.Empty;
    public long TotalBytes { get; init; }
    public long FreeBytes { get; init; }
    public long UsedBytes => Math.Max(0, TotalBytes - FreeBytes);
    public double UsedPercent => TotalBytes > 0 ? (UsedBytes * 100.0 / TotalBytes) : 0;
    public string FormattedTotal => SizeFormatter.Format(TotalBytes);
    public string FormattedUsed => SizeFormatter.Format(UsedBytes);
    public string FormattedFree => SizeFormatter.Format(FreeBytes);
}

public sealed class CleanupItem : INotifyPropertyChanged
{
    private bool _isSelected;
    private long _sizeBytes;
    private long _fileCount;
    private string _statusText = "待扫描";
    private bool _isCleaned;

    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string Advice { get; init; } = string.Empty;
    public SafetyTier Tier { get; init; }
    public CleanupActionKind ActionKind { get; init; }
    public List<string> TargetPaths { get; init; } = new();
    public List<string> FilePatterns { get; init; } = new();
    public string? CommandFileName { get; init; }
    public string? CommandArguments { get; init; }
    public bool RequiresAdmin { get; init; }
    public bool ExistsOnSystem { get; set; }

    public string DisplayPath => TargetPaths.FirstOrDefault() ?? string.Empty;

    public long SizeBytes
    {
        get => _sizeBytes;
        set
        {
            if (_sizeBytes == value) return;
            _sizeBytes = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(FormattedSize));
            OnPropertyChanged(nameof(CanSelect));
        }
    }

    public long FileCount
    {
        get => _fileCount;
        set
        {
            if (_fileCount == value) return;
            _fileCount = value;
            OnPropertyChanged();
        }
    }

    public bool CanSelect =>
        Tier != SafetyTier.Protected
        && ActionKind != CleanupActionKind.OpenLocationOnly
        && (SizeBytes > 0 || ActionKind == CleanupActionKind.RunCommand);

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            var next = value && CanSelect;
            if (_isSelected == next) return;
            _isSelected = next;
            OnPropertyChanged();
        }
    }

    public string StatusText
    {
        get => _statusText;
        set
        {
            if (_statusText == value) return;
            _statusText = value;
            OnPropertyChanged();
        }
    }

    public bool IsCleaned
    {
        get => _isCleaned;
        set
        {
            if (_isCleaned == value) return;
            _isCleaned = value;
            OnPropertyChanged();
        }
    }

    public string FormattedSize => SizeFormatter.Format(SizeBytes);

    public string TierBadge => Tier switch
    {
        SafetyTier.Safe => "安全可清",
        SafetyTier.Caution => "按需决策",
        SafetyTier.Protected => "系统保护",
        _ => "未知"
    };

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}

public sealed class FolderSizeEntry
{
    public string FullPath { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public int Depth { get; init; }
    public long SizeBytes { get; init; }
    public double SharePercent { get; init; }
    public string FormattedSize => SizeFormatter.Format(SizeBytes);
}

public sealed class LargeFileEntry
{
    public string FullPath { get; init; } = string.Empty;
    public string FileName { get; init; } = string.Empty;
    public string Directory { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTime LastModified { get; init; }
    public string FormattedSize => SizeFormatter.Format(SizeBytes);
}

public sealed class FullDiskScanResult
{
    public long TotalScannedBytes { get; init; }
    public long TotalFilesScanned { get; init; }
    public long AccessDeniedCount { get; init; }
    public double ElapsedSeconds { get; init; }
    public List<FolderSizeEntry> TopLevelFolders { get; init; } = new();
    public List<FolderSizeEntry> DeepLargeFolders { get; init; } = new();
    public List<LargeFileEntry> LargestFiles { get; init; } = new();
}

public sealed class InstalledAppEntry
{
    public string DisplayName { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string Publisher { get; init; } = string.Empty;
    public string InstallLocation { get; init; } = string.Empty;
    public string UninstallString { get; init; } = string.Empty;
    public long EstimatedSizeBytes { get; init; }
    public bool IsPotentialBloat { get; init; }
    public string CategoryHint { get; init; } = string.Empty;
    public string FormattedSize => EstimatedSizeBytes > 0 ? SizeFormatter.Format(EstimatedSizeBytes) : "未报告";
}

public sealed class BackgroundServiceEntry
{
    public string ServiceName { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string BinaryPath { get; init; } = string.Empty;
    public bool IsThirdPartyUpdater { get; init; }
}

public sealed class CleanupExecutionResult
{
    public string ItemId { get; init; } = string.Empty;
    public string ItemName { get; init; } = string.Empty;
    public bool Success { get; init; }
    public long BytesFreed { get; init; }
    public int FilesDeleted { get; init; }
    public int SkippedLockedCount { get; init; }
    public string Message { get; init; } = string.Empty;
    public bool WasDryRun { get; init; }
    public string FormattedFreed => SizeFormatter.Format(BytesFreed);
}

public sealed class CleanupSummaryReport
{
    public DateTime Timestamp { get; init; } = DateTime.Now;
    public bool WasDryRun { get; init; }
    public bool UsedRecycleBin { get; init; }
    public long TotalBytesFreed { get; init; }
    public int TotalFilesDeleted { get; init; }
    public int SucceededItems { get; init; }
    public int FailedOrSkippedItems { get; init; }
    public List<CleanupExecutionResult> Details { get; init; } = new();
    public string? LogFilePath { get; init; }
    public string FormattedTotalFreed => SizeFormatter.Format(TotalBytesFreed);
}

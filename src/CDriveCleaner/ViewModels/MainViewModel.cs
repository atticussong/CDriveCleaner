using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using CDriveCleaner.Models;
using CDriveCleaner.Services;

namespace CDriveCleaner.ViewModels;

public abstract class ObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    protected bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
            return false;
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }
}

public sealed class RelayCommand : ICommand
{
    private readonly Action _execute;
    private readonly Func<bool>? _canExecute;

    public RelayCommand(Action execute, Func<bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute?.Invoke() ?? true;

    public void Execute(object? parameter) => _execute();

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class RelayCommand<T> : ICommand
{
    private readonly Action<T?> _execute;
    private readonly Func<T?, bool>? _canExecute;

    public RelayCommand(Action<T?> execute, Func<T?, bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter)
    {
        if (_canExecute == null) return true;
        return parameter is T typed ? _canExecute(typed) : _canExecute(default);
    }

    public void Execute(object? parameter)
    {
        if (parameter is T typed)
            _execute(typed);
        else
            _execute(default);
    }

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class AsyncRelayCommand : ICommand
{
    private readonly Func<Task> _execute;
    private readonly Func<bool>? _canExecute;
    private bool _isExecuting;

    public AsyncRelayCommand(Func<Task> execute, Func<bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => !_isExecuting && (_canExecute?.Invoke() ?? true);

    public async void Execute(object? parameter)
    {
        if (!CanExecute(parameter)) return;
        _isExecuting = true;
        RaiseCanExecuteChanged();
        try
        {
            await _execute();
        }
        finally
        {
            _isExecuting = false;
            RaiseCanExecuteChanged();
        }
    }

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed record CleanupConfirmRequest(
    IReadOnlyList<CleanupItem> SelectedItems,
    long TotalBytes,
    bool UseRecycleBin,
    bool IsAdministrator);

public sealed class MainViewModel : ObservableObject
{
    private readonly IDiskScanner _diskScanner;
    private readonly ICleanupRuleEngine _ruleEngine;
    private readonly ICleanupExecutor _cleanupExecutor;
    private readonly ISoftwareAuditService _softwareAuditService;

    private CancellationTokenSource? _activeCts;
    private readonly StringBuilder _logBuilder = new();

    private DriveSummary _cDrive = new() { DriveLetter = "C:", VolumeLabel = "系统盘" };
    private DriveSummary _dDrive = new() { DriveLetter = "D:", VolumeLabel = "数据盘" };
    private bool _hasDDrive = true;

    private bool _isBusy;
    private bool _isScanningRules;
    private bool _isScanningDisk;
    private bool _isScanningSoftware;
    private bool _isCleaning;
    private string _statusMessage = "正在初始化 C 盘智能清洁助手...";

    private string _selectedTierFilter = "All";
    private bool _showEmptyItems;
    private bool _useRecycleBin = false;

    private int _selectedItemCount;
    private long _selectedTotalBytes;
    private int _safeItemCount;
    private int _cautionItemCount;
    private int _protectedItemCount;
    private int _visibleCleanupItemCount;

    private string _folderViewMode = "Combined";
    private List<FolderSizeEntry> _topLevelFoldersCache = new();
    private List<FolderSizeEntry> _deepLargeFoldersCache = new();
    private string _diskScanSummaryText = "尚未执行深度扫描 · 点击「深度扫描 C 盘」分析大目录与超大单文件 (≥ 100 MB)";
    private bool _hasDiskScanResult;

    private string _softwareSearchText = string.Empty;
    private string _softwareSummaryText = "点击「扫描已装软件与后台服务」查看占用较大的程序与第三方后台更新服务";
    private bool _hasSoftwareScanResult;

    private long _sessionBytesFreed;
    private int _sessionFilesDeleted;
    private string _lastRunModeText = "尚未执行清理";
    private string _lastLogFilePath = string.Empty;
    private string _logText = string.Empty;

    public MainViewModel(
        IDiskScanner diskScanner,
        ICleanupRuleEngine ruleEngine,
        ICleanupExecutor cleanupExecutor,
        ISoftwareAuditService softwareAuditService)
    {
        _diskScanner = diskScanner;
        _ruleEngine = ruleEngine;
        _cleanupExecutor = cleanupExecutor;
        _softwareAuditService = softwareAuditService;

        AllCleanupItems = new ObservableCollection<CleanupItem>();
        FilteredCleanupItems = CollectionViewSource.GetDefaultView(AllCleanupItems);
        FilteredCleanupItems.Filter = FilterCleanupItem;

        RankedFolders = new ObservableCollection<FolderSizeEntry>();
        LargestFiles = new ObservableCollection<LargeFileEntry>();

        InstalledApps = new ObservableCollection<InstalledAppEntry>();
        FilteredInstalledApps = CollectionViewSource.GetDefaultView(InstalledApps);
        FilteredInstalledApps.Filter = FilterInstalledApp;

        BackgroundServices = new ObservableCollection<BackgroundServiceEntry>();
        FilteredBackgroundServices = CollectionViewSource.GetDefaultView(BackgroundServices);
        FilteredBackgroundServices.Filter = FilterBackgroundService;

        ScanAllRulesCommand = new AsyncRelayCommand(ScanAllRulesAsync, () => !IsBusy);
        CancelOperationCommand = new RelayCommand(CancelActiveOperation, () => IsBusy && _activeCts != null);
        RestartAsAdminCommand = new RelayCommand(RestartAsAdministrator, () => !IsAdministrator);

        SelectAllSafeCommand = new RelayCommand(SelectAllSafe, () => !IsBusy && AllCleanupItems.Count > 0);
        DeselectAllCommand = new RelayCommand(DeselectAll, () => !IsBusy && SelectedItemCount > 0);
        DryRunCleanupCommand = new AsyncRelayCommand(() => RunCleanupAsync(dryRun: true), () => !IsBusy && SelectedItemCount > 0);
        ExecuteCleanupCommand = new AsyncRelayCommand(() => RunCleanupAsync(dryRun: false), () => !IsBusy && SelectedItemCount > 0);
        OpenItemLocationCommand = new RelayCommand<CleanupItem>(OpenCleanupItemLocation);

        ScanFullDriveCommand = new AsyncRelayCommand(ScanFullDriveAsync, () => !IsBusy);
        OpenFolderPathCommand = new RelayCommand<string>(OpenPathInExplorer);
        LocateFileCommand = new RelayCommand<string>(LocateFileInExplorer);

        ScanSoftwareCommand = new AsyncRelayCommand(ScanSoftwareAsync, () => !IsBusy);
        OpenAppLocationCommand = new RelayCommand<InstalledAppEntry>(OpenAppLocation);
        UninstallAppCommand = new RelayCommand<InstalledAppEntry>(UninstallApp);
        OpenServiceLocationCommand = new RelayCommand<BackgroundServiceEntry>(OpenServiceLocation);

        OpenLogDirectoryCommand = new RelayCommand(OpenLogDirectory);
        ClearLogViewCommand = new RelayCommand(ClearLogView);

        RefreshDrives();
        AppendLog($"应用启动完成 · 当前权限：{(IsAdministrator ? "管理员模式" : "标准权限")} · 日志目录：{LogDirectory}");
    }

    // ==================== Dialog Callbacks (Wired by View) ====================
    public Func<CleanupConfirmRequest, bool>? ConfirmCleanupDialog { get; set; }
    public Action<string, string, bool>? ShowInfoDialog { get; set; }
    public Action? RequestShutdownForElevation { get; set; }

    // ==================== Telemetry & Header Properties ====================
    public DriveSummary CDrive
    {
        get => _cDrive;
        private set => SetProperty(ref _cDrive, value);
    }

    public DriveSummary DDrive
    {
        get => _dDrive;
        private set => SetProperty(ref _dDrive, value);
    }

    public bool HasDDrive
    {
        get => _hasDDrive;
        private set => SetProperty(ref _hasDDrive, value);
    }

    public bool IsAdministrator => _cleanupExecutor.IsAdministrator;
    public string AdminBadgeText => IsAdministrator ? "🛡️ 管理员模式" : "⚠️ 标准权限";
    public string WorkspacePath => @"D:\CDriveCleaner";
    public string LogDirectory => _cleanupExecutor.LogDirectory;

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(CanCancel));
                RefreshCommandStates();
            }
        }
    }

    public bool CanCancel => IsBusy && _activeCts != null;

    public bool IsScanningRules
    {
        get => _isScanningRules;
        private set => SetProperty(ref _isScanningRules, value);
    }

    public bool IsScanningDisk
    {
        get => _isScanningDisk;
        private set => SetProperty(ref _isScanningDisk, value);
    }

    public bool IsScanningSoftware
    {
        get => _isScanningSoftware;
        private set => SetProperty(ref _isScanningSoftware, value);
    }

    public bool IsCleaning
    {
        get => _isCleaning;
        private set => SetProperty(ref _isCleaning, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => SetProperty(ref _statusMessage, value);
    }

    // ==================== Tab 1: Smart Tiered Cleanup ====================
    public ObservableCollection<CleanupItem> AllCleanupItems { get; }
    public ICollectionView FilteredCleanupItems { get; }

    public bool IsFilterAll
    {
        get => _selectedTierFilter == "All";
        set { if (value) SetTierFilter("All"); }
    }

    public bool IsFilterSafe
    {
        get => _selectedTierFilter == "Safe";
        set { if (value) SetTierFilter("Safe"); }
    }

    public bool IsFilterCaution
    {
        get => _selectedTierFilter == "Caution";
        set { if (value) SetTierFilter("Caution"); }
    }

    public bool IsFilterProtected
    {
        get => _selectedTierFilter == "Protected";
        set { if (value) SetTierFilter("Protected"); }
    }

    public bool ShowEmptyItems
    {
        get => _showEmptyItems;
        set
        {
            if (SetProperty(ref _showEmptyItems, value))
                RefreshCleanupView();
        }
    }

    public bool UseRecycleBin
    {
        get => _useRecycleBin;
        set => SetProperty(ref _useRecycleBin, value);
    }

    public int SelectedItemCount
    {
        get => _selectedItemCount;
        private set
        {
            if (SetProperty(ref _selectedItemCount, value))
            {
                OnPropertyChanged(nameof(SelectedSummaryText));
                OnPropertyChanged(nameof(HasSelectedItems));
                RefreshCommandStates();
            }
        }
    }

    public long SelectedTotalBytes
    {
        get => _selectedTotalBytes;
        private set
        {
            if (SetProperty(ref _selectedTotalBytes, value))
                OnPropertyChanged(nameof(SelectedSummaryText));
        }
    }

    public bool HasSelectedItems => SelectedItemCount > 0;

    public string SelectedSummaryText =>
        $"已勾选 {SelectedItemCount} 项 · 预计可释放 {SizeFormatter.Format(SelectedTotalBytes)}";

    public int VisibleCleanupItemCount
    {
        get => _visibleCleanupItemCount;
        private set => SetProperty(ref _visibleCleanupItemCount, value);
    }

    public string FilterAllLabel => $"全部 ({_safeItemCount + _cautionItemCount + _protectedItemCount})";
    public string FilterSafeLabel => $"🟢 安全可清 ({_safeItemCount})";
    public string FilterCautionLabel => $"🟡 按需决策 ({_cautionItemCount})";
    public string FilterProtectedLabel => $"🔴 系统保护区 ({_protectedItemCount})";

    // ==================== Tab 2: Space Explorer ====================
    public ObservableCollection<FolderSizeEntry> RankedFolders { get; }
    public ObservableCollection<LargeFileEntry> LargestFiles { get; }

    public bool IsFolderViewCombined
    {
        get => _folderViewMode == "Combined";
        set { if (value) SetFolderViewMode("Combined"); }
    }

    public bool IsFolderViewTop
    {
        get => _folderViewMode == "Top";
        set { if (value) SetFolderViewMode("Top"); }
    }

    public bool IsFolderViewDeep
    {
        get => _folderViewMode == "Deep";
        set { if (value) SetFolderViewMode("Deep"); }
    }

    public string DiskScanSummaryText
    {
        get => _diskScanSummaryText;
        private set => SetProperty(ref _diskScanSummaryText, value);
    }

    public bool HasDiskScanResult
    {
        get => _hasDiskScanResult;
        private set => SetProperty(ref _hasDiskScanResult, value);
    }

    // ==================== Tab 3: Installed Software & Services ====================
    public ObservableCollection<InstalledAppEntry> InstalledApps { get; }
    public ICollectionView FilteredInstalledApps { get; }

    public ObservableCollection<BackgroundServiceEntry> BackgroundServices { get; }
    public ICollectionView FilteredBackgroundServices { get; }

    public string SoftwareSearchText
    {
        get => _softwareSearchText;
        set
        {
            if (SetProperty(ref _softwareSearchText, value))
            {
                FilteredInstalledApps.Refresh();
                FilteredBackgroundServices.Refresh();
            }
        }
    }

    public string SoftwareSummaryText
    {
        get => _softwareSummaryText;
        private set => SetProperty(ref _softwareSummaryText, value);
    }

    public bool HasSoftwareScanResult
    {
        get => _hasSoftwareScanResult;
        private set => SetProperty(ref _hasSoftwareScanResult, value);
    }

    // ==================== Tab 4: Logs & Session Stats ====================
    public long SessionBytesFreed
    {
        get => _sessionBytesFreed;
        private set
        {
            if (SetProperty(ref _sessionBytesFreed, value))
                OnPropertyChanged(nameof(FormattedSessionFreed));
        }
    }

    public string FormattedSessionFreed => SizeFormatter.Format(SessionBytesFreed);

    public int SessionFilesDeleted
    {
        get => _sessionFilesDeleted;
        private set => SetProperty(ref _sessionFilesDeleted, value);
    }

    public string LastRunModeText
    {
        get => _lastRunModeText;
        private set => SetProperty(ref _lastRunModeText, value);
    }

    public string LastLogFilePath
    {
        get => _lastLogFilePath;
        private set => SetProperty(ref _lastLogFilePath, value);
    }

    public string LogText
    {
        get => _logText;
        private set => SetProperty(ref _logText, value);
    }

    // ==================== Commands ====================
    public AsyncRelayCommand ScanAllRulesCommand { get; }
    public RelayCommand CancelOperationCommand { get; }
    public RelayCommand RestartAsAdminCommand { get; }

    public RelayCommand SelectAllSafeCommand { get; }
    public RelayCommand DeselectAllCommand { get; }
    public AsyncRelayCommand DryRunCleanupCommand { get; }
    public AsyncRelayCommand ExecuteCleanupCommand { get; }
    public RelayCommand<CleanupItem> OpenItemLocationCommand { get; }

    public AsyncRelayCommand ScanFullDriveCommand { get; }
    public RelayCommand<string> OpenFolderPathCommand { get; }
    public RelayCommand<string> LocateFileCommand { get; }

    public AsyncRelayCommand ScanSoftwareCommand { get; }
    public RelayCommand<InstalledAppEntry> OpenAppLocationCommand { get; }
    public RelayCommand<InstalledAppEntry> UninstallAppCommand { get; }
    public RelayCommand<BackgroundServiceEntry> OpenServiceLocationCommand { get; }

    public RelayCommand OpenLogDirectoryCommand { get; }
    public RelayCommand ClearLogViewCommand { get; }

    // ==================== Initialization & Core Flows ====================
    public async Task InitializeAsync()
    {
        RefreshDrives();
        await ScanAllRulesAsync();
    }

    public void RefreshDrives()
    {
        try
        {
            CDrive = _diskScanner.GetDriveSummary(@"C:\");
        }
        catch (Exception ex)
        {
            AppendLog($"读取 C 盘容量失败：{ex.Message}");
        }

        try
        {
            var drives = _diskScanner.GetAllFixedDrives();
            var d = drives.FirstOrDefault(x =>
                x.DriveLetter.StartsWith("D", StringComparison.OrdinalIgnoreCase));
            if (d != null && d.TotalBytes > 0)
            {
                DDrive = d;
                HasDDrive = true;
            }
            else if (Directory.Exists(@"D:\"))
            {
                DDrive = _diskScanner.GetDriveSummary(@"D:\");
                HasDDrive = DDrive.TotalBytes > 0;
            }
            else
            {
                HasDDrive = false;
            }
        }
        catch
        {
            HasDDrive = false;
        }
    }

    private async Task ScanAllRulesAsync()
    {
        if (IsBusy) return;

        using var cts = new CancellationTokenSource();
        _activeCts = cts;
        IsBusy = true;
        IsScanningRules = true;
        StatusMessage = "正在扫描 C 盘安全可清理项与系统空间...";
        AppendLog("开始执行一键分层规则扫描...");

        var progress = new Progress<string>(msg => StatusMessage = msg);

        try
        {
            RefreshDrives();
            var items = await _ruleEngine.ScanAllRulesAsync(progress, cts.Token);

            UnsubscribeAllCleanupItems();
            AllCleanupItems.Clear();

            foreach (var item in items)
            {
                // Auto-select safe items that don't require unavailable admin privileges
                if (item.Tier == SafetyTier.Safe
                    && item.CanSelect
                    && item.SizeBytes > 0
                    && (!item.RequiresAdmin || IsAdministrator))
                {
                    item.IsSelected = true;
                }

                item.PropertyChanged += OnCleanupItemPropertyChanged;
                AllCleanupItems.Add(item);
            }

            RefreshCleanupView();
            RecalculateSelectionSummary();

            var safeReclaimable = AllCleanupItems
                .Where(x => x.Tier == SafetyTier.Safe && x.CanSelect)
                .Sum(x => x.SizeBytes);

            StatusMessage = $"规则扫描完成 · 发现 {AllCleanupItems.Count} 项策略，安全可清合计 {SizeFormatter.Format(safeReclaimable)}";
            AppendLog($"规则扫描完成：共 {AllCleanupItems.Count} 项；安全可清预计 {SizeFormatter.Format(safeReclaimable)}；C 盘剩余 {CDrive.FormattedFree}。");
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "已取消规则扫描";
            AppendLog("规则扫描已被用户取消。");
        }
        catch (Exception ex)
        {
            StatusMessage = $"规则扫描失败：{ex.Message}";
            AppendLog($"[错误] 规则扫描异常：{ex.Message}");
        }
        finally
        {
            IsScanningRules = false;
            _activeCts = null;
            IsBusy = false;
        }
    }

    private async Task RunCleanupAsync(bool dryRun)
    {
        if (IsBusy) return;

        var selected = AllCleanupItems
            .Where(x => x.IsSelected && x.CanSelect && x.Tier != SafetyTier.Protected)
            .ToList();

        if (selected.Count == 0)
        {
            ShowInfoDialog?.Invoke("未选择清理项", "请先勾选至少一个可清理项后再执行。", false);
            return;
        }

        var totalBytes = selected.Sum(x => x.SizeBytes);

        if (!dryRun)
        {
            var confirmReq = new CleanupConfirmRequest(selected, totalBytes, UseRecycleBin, IsAdministrator);
            var confirmed = ConfirmCleanupDialog?.Invoke(confirmReq) ?? false;
            if (!confirmed)
                return;
        }

        using var cts = new CancellationTokenSource();
        _activeCts = cts;
        IsBusy = true;
        IsCleaning = true;

        var modeText = dryRun
            ? "模拟预览 (Dry-Run)"
            : (UseRecycleBin ? "真实清理 (批量移入回收站，>256MB 自动直删)" : "真实清理 (极速后台直删 · 低 I/O 不卡系统)");

        StatusMessage = dryRun ? "正在执行模拟预览 (不会删除任何文件)..." : "正在执行安全清理...";
        AppendLog($"开始{modeText}：已选 {selected.Count} 项，预计 {SizeFormatter.Format(totalBytes)}...");

        var progress = new Progress<string>(msg => StatusMessage = msg);

        try
        {
            var report = await _cleanupExecutor.ExecuteAsync(
                selected,
                dryRun,
                UseRecycleBin,
                progress,
                cts.Token);

            var detailById = report.Details.ToDictionary(d => d.ItemId, StringComparer.OrdinalIgnoreCase);

            foreach (var item in selected)
            {
                if (!detailById.TryGetValue(item.Id, out var detail)) continue;

                if (dryRun)
                {
                    item.StatusText = detail.Success
                        ? $"模拟可释放 {detail.FormattedFreed}"
                        : (string.IsNullOrWhiteSpace(detail.Message) ? "模拟跳过" : detail.Message);
                }
                else
                {
                    if (detail.Success)
                    {
                        item.IsCleaned = true;
                        item.IsSelected = false;
                        item.StatusText = detail.SkippedLockedCount > 0
                            ? $"已释放 {detail.FormattedFreed} (跳过占用 {detail.SkippedLockedCount})"
                            : $"已释放 {detail.FormattedFreed}";
                        item.SizeBytes = Math.Max(0, item.SizeBytes - detail.BytesFreed);
                    }
                    else
                    {
                        item.StatusText = string.IsNullOrWhiteSpace(detail.Message) ? "未完成/需管理员" : detail.Message;
                    }
                }

                AppendLog($"  - [{item.Name}] {(detail.Success ? "成功" : "提示")}：{detail.FormattedFreed} ({detail.FilesDeleted} 文件，跳过占用 {detail.SkippedLockedCount}) {detail.Message}");
            }

            LastRunModeText = modeText;
            if (!string.IsNullOrWhiteSpace(report.LogFilePath))
                LastLogFilePath = report.LogFilePath;

            if (!dryRun)
            {
                SessionBytesFreed += report.TotalBytesFreed;
                SessionFilesDeleted += report.TotalFilesDeleted;
                RefreshDrives();
            }

            RecalculateSelectionSummary();
            RefreshCleanupView();

            var summaryLine = dryRun
                ? $"模拟预览完成：预计可释放 {report.FormattedTotalFreed}（约 {report.TotalFilesDeleted} 个文件），未修改磁盘数据。"
                : $"清理完成：本次释放 {report.FormattedTotalFreed}（清理 {report.TotalFilesDeleted} 个文件，成功 {report.SucceededItems} 项，跳过/失败 {report.FailedOrSkippedItems} 项）。";

            StatusMessage = summaryLine;
            AppendLog(summaryLine);
            if (!string.IsNullOrWhiteSpace(report.LogFilePath))
                AppendLog($"清理报告已保存：{report.LogFilePath}");

            ShowInfoDialog?.Invoke(
                dryRun ? "模拟预览结果 (Dry-Run)" : "清理执行完成",
                BuildReportDialogText(report, dryRun),
                false);
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "已取消清理任务";
            AppendLog("清理操作已被用户取消。");
        }
        catch (Exception ex)
        {
            StatusMessage = $"清理过程发生异常：{ex.Message}";
            AppendLog($"[错误] 清理执行异常：{ex.Message}");
            ShowInfoDialog?.Invoke("执行异常", $"清理过程中发生异常：\n{ex.Message}", true);
        }
        finally
        {
            IsCleaning = false;
            _activeCts = null;
            IsBusy = false;
        }
    }

    private async Task ScanFullDriveAsync()
    {
        if (IsBusy) return;

        using var cts = new CancellationTokenSource();
        _activeCts = cts;
        IsBusy = true;
        IsScanningDisk = true;
        StatusMessage = "正在深度扫描 C 盘大目录与 ≥100 MB 超大单文件...";
        AppendLog("开始深度扫描 C:\\ 全盘空间结构...");

        var progress = new Progress<string>(msg => StatusMessage = msg);

        try
        {
            var result = await _diskScanner.ScanFullDriveAsync(
                @"C:\",
                100L * 1024 * 1024,
                progress,
                cts.Token);

            _topLevelFoldersCache = result.TopLevelFolders
                .OrderByDescending(f => f.SizeBytes)
                .ToList();

            _deepLargeFoldersCache = result.DeepLargeFolders
                .OrderByDescending(f => f.SizeBytes)
                .ToList();

            RebuildRankedFolders();

            LargestFiles.Clear();
            foreach (var file in result.LargestFiles.OrderByDescending(f => f.SizeBytes).Take(60))
                LargestFiles.Add(file);

            HasDiskScanResult = true;
            DiskScanSummaryText =
                $"已扫描 {result.TotalFilesScanned:N0} 个文件 · 共 {SizeFormatter.Format(result.TotalScannedBytes)} · 耗时 {result.ElapsedSeconds:F1} 秒 · 跳过受限目录 {result.AccessDeniedCount:N0} 处";
            StatusMessage = $"深度扫描完成 · 发现 {LargestFiles.Count} 个超大文件 (≥100 MB)";
            AppendLog($"深度扫描完成：{DiskScanSummaryText}；大目录 {_topLevelFoldersCache.Count + _deepLargeFoldersCache.Count} 项，超大单文件 {LargestFiles.Count} 项。");
            RefreshDrives();
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "已取消 C 盘深度扫描";
            AppendLog("C 盘深度扫描已被用户取消。");
        }
        catch (Exception ex)
        {
            StatusMessage = $"深度扫描失败：{ex.Message}";
            AppendLog($"[错误] 深度扫描异常：{ex.Message}");
        }
        finally
        {
            IsScanningDisk = false;
            _activeCts = null;
            IsBusy = false;
        }
    }

    private async Task ScanSoftwareAsync()
    {
        if (IsBusy) return;

        using var cts = new CancellationTokenSource();
        _activeCts = cts;
        IsBusy = true;
        IsScanningSoftware = true;
        StatusMessage = "正在扫描已安装软件与第三方后台服务...";
        AppendLog("开始扫描已安装软件与第三方后台更新服务...");

        var progress = new Progress<string>(msg => StatusMessage = msg);

        try
        {
            var (apps, services) = await _softwareAuditService.ScanInstalledAsync(progress, cts.Token);

            InstalledApps.Clear();
            foreach (var app in apps.OrderByDescending(a => a.EstimatedSizeBytes))
                InstalledApps.Add(app);

            BackgroundServices.Clear();
            foreach (var svc in services)
                BackgroundServices.Add(svc);

            FilteredInstalledApps.Refresh();
            FilteredBackgroundServices.Refresh();

            HasSoftwareScanResult = true;
            var updaterCount = services.Count(s => s.IsThirdPartyUpdater);
            SoftwareSummaryText =
                $"已发现 {InstalledApps.Count} 款已装软件 · {BackgroundServices.Count} 个第三方后台服务（其中更新/驻留类 {updaterCount} 个）";
            StatusMessage = $"软件与服务审计完成 · 共 {InstalledApps.Count} 款软件";
            AppendLog($"软件审计完成：{SoftwareSummaryText}");
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "已取消软件与服务扫描";
            AppendLog("软件与服务扫描已被用户取消。");
        }
        catch (Exception ex)
        {
            StatusMessage = $"软件与服务扫描失败：{ex.Message}";
            AppendLog($"[错误] 软件扫描异常：{ex.Message}");
        }
        finally
        {
            IsScanningSoftware = false;
            _activeCts = null;
            IsBusy = false;
        }
    }

    // ==================== Selection & Filter Helpers ====================
    private void SetTierFilter(string filter)
    {
        if (_selectedTierFilter == filter) return;
        _selectedTierFilter = filter;
        OnPropertyChanged(nameof(IsFilterAll));
        OnPropertyChanged(nameof(IsFilterSafe));
        OnPropertyChanged(nameof(IsFilterCaution));
        OnPropertyChanged(nameof(IsFilterProtected));
        RefreshCleanupView();
    }

    private bool FilterCleanupItem(object obj)
    {
        if (obj is not CleanupItem item) return false;

        var matchesTier = _selectedTierFilter switch
        {
            "Safe" => item.Tier == SafetyTier.Safe,
            "Caution" => item.Tier == SafetyTier.Caution,
            "Protected" => item.Tier == SafetyTier.Protected,
            _ => true
        };
        if (!matchesTier) return false;

        if (!ShowEmptyItems)
        {
            var isEmpty = item.SizeBytes <= 0
                          && item.Tier != SafetyTier.Protected
                          && !(item.ActionKind == CleanupActionKind.RunCommand && item.ExistsOnSystem);
            if (isEmpty) return false;
        }

        return true;
    }

    private void RefreshCleanupView()
    {
        FilteredCleanupItems.Refresh();

        int visibleTotal = 0;
        foreach (var _ in FilteredCleanupItems)
            visibleTotal++;
        VisibleCleanupItemCount = visibleTotal;

        bool IsVisibleInCurrentEmptyMode(CleanupItem item)
        {
            if (ShowEmptyItems) return true;
            return item.SizeBytes > 0
                   || item.Tier == SafetyTier.Protected
                   || (item.ActionKind == CleanupActionKind.RunCommand && item.ExistsOnSystem);
        }

        _safeItemCount = AllCleanupItems.Count(x => x.Tier == SafetyTier.Safe && IsVisibleInCurrentEmptyMode(x));
        _cautionItemCount = AllCleanupItems.Count(x => x.Tier == SafetyTier.Caution && IsVisibleInCurrentEmptyMode(x));
        _protectedItemCount = AllCleanupItems.Count(x => x.Tier == SafetyTier.Protected && IsVisibleInCurrentEmptyMode(x));

        OnPropertyChanged(nameof(FilterAllLabel));
        OnPropertyChanged(nameof(FilterSafeLabel));
        OnPropertyChanged(nameof(FilterCautionLabel));
        OnPropertyChanged(nameof(FilterProtectedLabel));
    }

    private void SelectAllSafe()
    {
        foreach (var item in AllCleanupItems)
        {
            if (item.Tier == SafetyTier.Safe && item.CanSelect)
                item.IsSelected = true;
        }
        RecalculateSelectionSummary();
    }

    private void DeselectAll()
    {
        foreach (var item in AllCleanupItems)
        {
            if (item.IsSelected)
                item.IsSelected = false;
        }
        RecalculateSelectionSummary();
    }

    private void OnCleanupItemPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(CleanupItem.IsSelected) or nameof(CleanupItem.SizeBytes))
            RecalculateSelectionSummary();
    }

    private void UnsubscribeAllCleanupItems()
    {
        foreach (var item in AllCleanupItems)
            item.PropertyChanged -= OnCleanupItemPropertyChanged;
    }

    private void RecalculateSelectionSummary()
    {
        var selected = AllCleanupItems.Where(x => x.IsSelected && x.CanSelect).ToList();
        SelectedItemCount = selected.Count;
        SelectedTotalBytes = selected.Sum(x => x.SizeBytes);
    }

    // ==================== Tab 2 Folder Mode Helpers ====================
    private void SetFolderViewMode(string mode)
    {
        if (_folderViewMode == mode) return;
        _folderViewMode = mode;
        OnPropertyChanged(nameof(IsFolderViewCombined));
        OnPropertyChanged(nameof(IsFolderViewTop));
        OnPropertyChanged(nameof(IsFolderViewDeep));
        RebuildRankedFolders();
    }

    private void RebuildRankedFolders()
    {
        RankedFolders.Clear();
        IEnumerable<FolderSizeEntry> source = _folderViewMode switch
        {
            "Top" => _topLevelFoldersCache,
            "Deep" => _deepLargeFoldersCache,
            _ => _topLevelFoldersCache
                .Concat(_deepLargeFoldersCache)
                .GroupBy(f => f.FullPath, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .OrderByDescending(f => f.SizeBytes)
                .Take(100)
        };

        foreach (var folder in source)
            RankedFolders.Add(folder);
    }

    // ==================== Tab 3 Search Filters ====================
    private bool FilterInstalledApp(object obj)
    {
        if (obj is not InstalledAppEntry app) return false;
        if (string.IsNullOrWhiteSpace(SoftwareSearchText)) return true;
        var q = SoftwareSearchText.Trim();
        return app.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase)
               || app.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase)
               || app.CategoryHint.Contains(q, StringComparison.OrdinalIgnoreCase)
               || app.InstallLocation.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterBackgroundService(object obj)
    {
        if (obj is not BackgroundServiceEntry svc) return false;
        if (string.IsNullOrWhiteSpace(SoftwareSearchText)) return true;
        var q = SoftwareSearchText.Trim();
        return svc.ServiceName.Contains(q, StringComparison.OrdinalIgnoreCase)
               || svc.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase)
               || svc.BinaryPath.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    // ==================== Shell & Utility Actions ====================
    private void CancelActiveOperation()
    {
        try
        {
            _activeCts?.Cancel();
            StatusMessage = "正在取消当前任务...";
        }
        catch
        {
            // Ignore cancellation race
        }
    }

    private void RestartAsAdministrator()
    {
        if (IsAdministrator) return;
        AppendLog("正在请求以管理员身份重启应用...");
        if (_cleanupExecutor.RestartAsAdministrator())
        {
            RequestShutdownForElevation?.Invoke();
        }
        else
        {
            AppendLog("用户取消了管理员提权请求或提权启动失败。");
        }
    }

    private void OpenCleanupItemLocation(CleanupItem? item)
    {
        if (item == null) return;

        if (item.ActionKind == CleanupActionKind.EmptyRecycleBin)
        {
            try
            {
                Process.Start(new ProcessStartInfo("explorer.exe", "shell:RecycleBinFolder")
                {
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                AppendLog($"无法打开回收站：{ex.Message}");
            }
            return;
        }

        var pathToOpen = item.TargetPaths.FirstOrDefault(p => Directory.Exists(p) || File.Exists(p))
                         ?? item.TargetPaths.FirstOrDefault();

        if (string.IsNullOrWhiteSpace(pathToOpen))
        {
            if (item.ActionKind == CleanupActionKind.RunCommand)
                pathToOpen = @"C:\";
            else
                return;
        }

        OpenPathInExplorer(pathToOpen);
    }

    private void OpenPathInExplorer(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            var resolved = Environment.ExpandEnvironmentVariables(path);
            if (File.Exists(resolved))
            {
                LocateFileInExplorer(resolved);
                return;
            }

            if (!Directory.Exists(resolved))
            {
                var parent = Path.GetDirectoryName(resolved);
                if (!string.IsNullOrWhiteSpace(parent) && Directory.Exists(parent))
                    resolved = parent;
            }

            _softwareAuditService.OpenInExplorer(resolved);
        }
        catch (Exception ex)
        {
            AppendLog($"打开目录失败 ({path})：{ex.Message}");
        }
    }

    private void LocateFileInExplorer(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return;
        try
        {
            if (File.Exists(filePath))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{filePath}\"")
                {
                    UseShellExecute = true
                });
            }
            else
            {
                OpenPathInExplorer(Path.GetDirectoryName(filePath));
            }
        }
        catch (Exception ex)
        {
            AppendLog($"定位文件失败 ({filePath})：{ex.Message}");
        }
    }

    private void OpenAppLocation(InstalledAppEntry? app)
    {
        if (app == null || string.IsNullOrWhiteSpace(app.InstallLocation))
        {
            ShowInfoDialog?.Invoke("无安装目录", "该软件未在注册表中记录安装目录。", false);
            return;
        }
        OpenPathInExplorer(app.InstallLocation);
    }

    private void UninstallApp(InstalledAppEntry? app)
    {
        if (app == null) return;
        if (string.IsNullOrWhiteSpace(app.UninstallString))
        {
            ShowInfoDialog?.Invoke("无法卸载", $"「{app.DisplayName}」未提供卸载命令，请通过 Windows「设置 -> 应用」进行卸载。", false);
            return;
        }

        AppendLog($"正在启动卸载程序：{app.DisplayName}...");
        if (!_softwareAuditService.LaunchUninstaller(app, out var errorMessage))
        {
            AppendLog($"启动卸载程序失败 ({app.DisplayName})：{errorMessage}");
            ShowInfoDialog?.Invoke("启动卸载失败", $"无法启动「{app.DisplayName}」的卸载程序：\n{errorMessage}", true);
        }
    }

    private void OpenServiceLocation(BackgroundServiceEntry? svc)
    {
        if (svc == null || string.IsNullOrWhiteSpace(svc.BinaryPath)) return;
        var cleanedPath = ExtractExecutablePath(svc.BinaryPath);
        if (!string.IsNullOrWhiteSpace(cleanedPath))
            LocateFileInExplorer(cleanedPath);
    }

    private void OpenLogDirectory()
    {
        try
        {
            Directory.CreateDirectory(LogDirectory);
            _softwareAuditService.OpenInExplorer(LogDirectory);
        }
        catch (Exception ex)
        {
            AppendLog($"无法打开日志目录：{ex.Message}");
        }
    }

    private void ClearLogView()
    {
        _logBuilder.Clear();
        LogText = string.Empty;
        AppendLog("已清空当前日志视图（磁盘上的历史日志文件保留在 D:\\CDriveCleaner\\logs）。");
    }

    private void AppendLog(string message)
    {
        var line = $"[{DateTime.Now:HH:mm:ss}] {message}";
        void Update()
        {
            if (_logBuilder.Length > 0)
                _logBuilder.AppendLine();
            _logBuilder.Append(line);
            LogText = _logBuilder.ToString();
        }

        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher != null && !dispatcher.CheckAccess())
            dispatcher.Invoke(Update);
        else
            Update();
    }

    private void RefreshCommandStates()
    {
        ScanAllRulesCommand.RaiseCanExecuteChanged();
        CancelOperationCommand.RaiseCanExecuteChanged();
        RestartAsAdminCommand.RaiseCanExecuteChanged();
        SelectAllSafeCommand.RaiseCanExecuteChanged();
        DeselectAllCommand.RaiseCanExecuteChanged();
        DryRunCleanupCommand.RaiseCanExecuteChanged();
        ExecuteCleanupCommand.RaiseCanExecuteChanged();
        ScanFullDriveCommand.RaiseCanExecuteChanged();
        ScanSoftwareCommand.RaiseCanExecuteChanged();
    }

    private static string BuildReportDialogText(CleanupSummaryReport report, bool dryRun)
    {
        var sb = new StringBuilder();
        if (dryRun)
        {
            sb.AppendLine("本次为安全模拟预览（Dry-Run），未删除或修改任何文件。");
            sb.AppendLine();
            sb.AppendLine($"• 预计可释放空间：{report.FormattedTotalFreed}");
            sb.AppendLine($"• 预计涉及文件数：{report.TotalFilesDeleted:N0} 个");
            sb.AppendLine($"• 通过模拟检查项：{report.SucceededItems} 项（跳过/需注意 {report.FailedOrSkippedItems} 项）");
        }
        else
        {
            sb.AppendLine($"清理模式：{(report.UsedRecycleBin ? "优先移入回收站（可撤回）" : "永久删除")}");
            sb.AppendLine();
            sb.AppendLine($"• 实际释放空间：{report.FormattedTotalFreed}");
            sb.AppendLine($"• 已清理文件数：{report.TotalFilesDeleted:N0} 个");
            sb.AppendLine($"• 成功项：{report.SucceededItems} 项 · 跳过/未完成：{report.FailedOrSkippedItems} 项");
        }

        if (!string.IsNullOrWhiteSpace(report.LogFilePath))
        {
            sb.AppendLine();
            sb.AppendLine($"详细日志：{report.LogFilePath}");
        }

        return sb.ToString().TrimEnd();
    }

    private static string ExtractExecutablePath(string rawCommand)
    {
        var trimmed = rawCommand.Trim();
        if (trimmed.StartsWith('"'))
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
                return Environment.ExpandEnvironmentVariables(trimmed[1..endQuote]);
        }

        var exeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0)
            return Environment.ExpandEnvironmentVariables(trimmed[..(exeIdx + 4)].Trim('"'));

        return Environment.ExpandEnvironmentVariables(trimmed);
    }
}

using System.Text;
using System.Windows;
using System.Windows.Controls;
using CDriveCleaner.Models;
using CDriveCleaner.ViewModels;

namespace CDriveCleaner.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _initialized;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        _viewModel = viewModel;
        DataContext = _viewModel;

        _viewModel.ConfirmCleanupDialog = ShowCleanupConfirmationDialog;
        _viewModel.ShowInfoDialog = ShowInformationDialog;
        _viewModel.RequestShutdownForElevation = () => Application.Current.Shutdown();

        Loaded += MainWindow_Loaded;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        if (_initialized) return;
        _initialized = true;
        await _viewModel.InitializeAsync();
    }

    private bool ShowCleanupConfirmationDialog(CleanupConfirmRequest request)
    {
        var sb = new StringBuilder();
        sb.AppendLine("请确认即将执行的 C 盘清理操作：");
        sb.AppendLine();
        sb.AppendLine($"• 已勾选清理项：{request.SelectedItems.Count} 项");
        sb.AppendLine($"• 预计可释放空间：{SizeFormatter.Format(request.TotalBytes)}");
        sb.AppendLine($"• 删除方式：{(request.UseRecycleBin ? "♻️ 批量移入回收站（≤256 MB 可撤回；>256 MB 自动直删；注意移入回收站需清空才会真正腾出 C 盘空间）" : "⚡ 极速后台直删（低 I/O 优先级不卡其他程序，立即释放 C 盘真实空间，不可从回收站恢复）")}");

        var cautionItems = request.SelectedItems
            .Where(x => x.Tier == SafetyTier.Caution)
            .ToList();

        if (cautionItems.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"⚠️ 包含 {cautionItems.Count} 项「按需决策 (🟡)」操作，请再次确认：");
            foreach (var item in cautionItems)
            {
                sb.AppendLine($"   - {item.Name} ({item.FormattedSize})");
            }
        }

        var adminNeeded = request.SelectedItems
            .Where(x => x.RequiresAdmin && !request.IsAdministrator)
            .ToList();

        if (adminNeeded.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"🛡️ 提示：其中 {adminNeeded.Count} 项需要管理员权限，当前为标准权限，部分文件可能被跳过（可点击右上角「以管理员重启」）。");
        }

        sb.AppendLine();
        sb.AppendLine("待清理清单预览：");
        foreach (var item in request.SelectedItems.Take(8))
        {
            sb.AppendLine($"  [{item.TierBadge}] {item.Name} — {item.FormattedSize}");
        }
        if (request.SelectedItems.Count > 8)
        {
            sb.AppendLine($"  ... 以及其余 {request.SelectedItems.Count - 8} 项");
        }

        sb.AppendLine();
        sb.Append("确定要继续执行清理吗？");

        var icon = (cautionItems.Count > 0 || !request.UseRecycleBin)
            ? MessageBoxImage.Warning
            : MessageBoxImage.Question;

        var result = MessageBox.Show(
            this,
            sb.ToString(),
            "确认执行 C 盘清理",
            MessageBoxButton.YesNo,
            icon,
            MessageBoxResult.No);

        return result == MessageBoxResult.Yes;
    }

    private void ShowInformationDialog(string title, string message, bool isError)
    {
        MessageBox.Show(
            this,
            message,
            title,
            MessageBoxButton.OK,
            isError ? MessageBoxImage.Error : MessageBoxImage.Information);
    }

    private void LogConsoleTextBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (sender is TextBox tb)
            tb.ScrollToEnd();
    }
}

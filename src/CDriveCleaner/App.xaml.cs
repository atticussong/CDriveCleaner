using System.Windows;
using CDriveCleaner.Services;
using CDriveCleaner.ViewModels;
using CDriveCleaner.Views;

namespace CDriveCleaner;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show(
                $"程序遇到未处理异常：\n{args.Exception.Message}",
                "C盘智能清洁助手 - 运行提示",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            args.Handled = true;
        };

        IDiskScanner diskScanner = new FastDiskScanner();
        ICleanupRuleEngine ruleEngine = new CleanupRuleEngine(diskScanner);
        ICleanupExecutor cleanupExecutor = new CleanupExecutor();
        ISoftwareAuditService softwareAuditService = new SoftwareAuditService();

        var viewModel = new MainViewModel(
            diskScanner,
            ruleEngine,
            cleanupExecutor,
            softwareAuditService);

        var window = new MainWindow(viewModel);
        MainWindow = window;
        window.Show();
    }
}

using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using CDriveCleaner.Models;

namespace CDriveCleaner.Converters;

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var flag = value is bool b && b;
        var invert = parameter is string s && s.Equals("Invert", StringComparison.OrdinalIgnoreCase);
        if (invert) flag = !flag;
        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is Visibility.Visible;
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is bool b ? !b : true;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is bool b ? !b : false;
}

public sealed class StringNotEmptyToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var hasText = value is string s && !string.IsNullOrWhiteSpace(s);
        var invert = parameter is string p && p.Equals("Invert", StringComparison.OrdinalIgnoreCase);
        if (invert) hasText = !hasText;
        if (targetType == typeof(bool) || targetType == typeof(bool?))
            return hasText;
        return hasText ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class StringNotEmptyToBoolConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is string s && !string.IsNullOrWhiteSpace(s);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class CountToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var count = value switch
        {
            int i => i,
            long l => l,
            _ => 0
        };
        var showWhenEmpty = parameter is string p && p.Equals("Zero", StringComparison.OrdinalIgnoreCase);
        var visible = showWhenEmpty ? count == 0 : count > 0;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class TierToBadgeBackgroundConverter : IValueConverter
{
    private static readonly SolidColorBrush SafeBg = FreezeBrush(Color.FromRgb(6, 78, 59));
    private static readonly SolidColorBrush CautionBg = FreezeBrush(Color.FromRgb(69, 26, 3));
    private static readonly SolidColorBrush ProtectedBg = FreezeBrush(Color.FromRgb(69, 10, 10));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is SafetyTier tier
            ? tier switch
            {
                SafetyTier.Safe => SafeBg,
                SafetyTier.Caution => CautionBg,
                SafetyTier.Protected => ProtectedBg,
                _ => SafeBg
            }
            : SafeBg;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class TierToBadgeForegroundConverter : IValueConverter
{
    private static readonly SolidColorBrush SafeFg = FreezeBrush(Color.FromRgb(52, 211, 153));
    private static readonly SolidColorBrush CautionFg = FreezeBrush(Color.FromRgb(251, 191, 36));
    private static readonly SolidColorBrush ProtectedFg = FreezeBrush(Color.FromRgb(248, 113, 113));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is SafetyTier tier
            ? tier switch
            {
                SafetyTier.Safe => SafeFg,
                SafetyTier.Caution => CautionFg,
                SafetyTier.Protected => ProtectedFg,
                _ => SafeFg
            }
            : SafeFg;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class TierToBadgeBorderConverter : IValueConverter
{
    private static readonly SolidColorBrush SafeBorder = FreezeBrush(Color.FromRgb(5, 150, 105));
    private static readonly SolidColorBrush CautionBorder = FreezeBrush(Color.FromRgb(217, 119, 6));
    private static readonly SolidColorBrush ProtectedBorder = FreezeBrush(Color.FromRgb(220, 38, 38));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is SafetyTier tier
            ? tier switch
            {
                SafetyTier.Safe => SafeBorder,
                SafetyTier.Caution => CautionBorder,
                SafetyTier.Protected => ProtectedBorder,
                _ => SafeBorder
            }
            : SafeBorder;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class TierToEmojiLabelConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is SafetyTier tier
            ? tier switch
            {
                SafetyTier.Safe => "🟢 安全可清",
                SafetyTier.Caution => "🟡 按需决策",
                SafetyTier.Protected => "🔴 保护区",
                _ => "未知"
            }
            : string.Empty;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class DriveUsageToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush LowBrush = FreezeBrush(Color.FromRgb(16, 185, 129));
    private static readonly SolidColorBrush MediumBrush = FreezeBrush(Color.FromRgb(245, 158, 11));
    private static readonly SolidColorBrush HighBrush = FreezeBrush(Color.FromRgb(239, 68, 68));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var percent = value switch
        {
            double d => d,
            float f => f,
            int i => i,
            _ => 0.0
        };

        if (percent > 85.0) return HighBrush;
        if (percent >= 70.0) return MediumBrush;
        return LowBrush;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class StatusTextToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush SuccessBrush = FreezeBrush(Color.FromRgb(52, 211, 153));
    private static readonly SolidColorBrush WarningBrush = FreezeBrush(Color.FromRgb(251, 191, 36));
    private static readonly SolidColorBrush DangerBrush = FreezeBrush(Color.FromRgb(248, 113, 113));
    private static readonly SolidColorBrush InfoBrush = FreezeBrush(Color.FromRgb(96, 165, 250));
    private static readonly SolidColorBrush MutedBrush = FreezeBrush(Color.FromRgb(148, 163, 184));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var text = value as string ?? string.Empty;
        if (text.Contains("已释放") || text.Contains("已完成") || text.Contains("成功") || text.Contains("模拟"))
            return SuccessBrush;
        if (text.Contains("失败") || text.Contains("保护") || text.Contains("拒绝"))
            return DangerBrush;
        if (text.Contains("管理员") || text.Contains("占用") || text.Contains("跳过") || text.Contains("手动"))
            return WarningBrush;
        if (text.Contains("无需清理"))
            return MutedBrush;
        return InfoBrush;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class AdminBadgeBackgroundConverter : IValueConverter
{
    private static readonly SolidColorBrush AdminBg = FreezeBrush(Color.FromRgb(6, 78, 59));
    private static readonly SolidColorBrush StandardBg = FreezeBrush(Color.FromRgb(69, 26, 3));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is true ? AdminBg : StandardBg;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class AdminBadgeForegroundConverter : IValueConverter
{
    private static readonly SolidColorBrush AdminFg = FreezeBrush(Color.FromRgb(52, 211, 153));
    private static readonly SolidColorBrush StandardFg = FreezeBrush(Color.FromRgb(251, 191, 36));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is true ? AdminFg : StandardFg;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class AdminBadgeBorderConverter : IValueConverter
{
    private static readonly SolidColorBrush AdminBorder = FreezeBrush(Color.FromRgb(5, 150, 105));
    private static readonly SolidColorBrush StandardBorder = FreezeBrush(Color.FromRgb(217, 119, 6));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is true ? AdminBorder : StandardBorder;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class ServiceStatusToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush RunningBrush = FreezeBrush(Color.FromRgb(251, 191, 36));
    private static readonly SolidColorBrush StoppedBrush = FreezeBrush(Color.FromRgb(148, 163, 184));

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var text = value as string ?? string.Empty;
        if (text.Contains("运行", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("Running", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("自动", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("Auto", StringComparison.OrdinalIgnoreCase))
        {
            return RunningBrush;
        }
        return StoppedBrush;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }
}

public sealed class DepthToLabelConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is int depth
            ? depth <= 1 ? "一级目录" : $"深层 L{depth}"
            : string.Empty;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

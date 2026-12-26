using System.Runtime.InteropServices;

namespace CDriveCleaner.Services;

/// <summary>
/// Places the current native Windows thread into THREAD_MODE_BACKGROUND_BEGIN,
/// lowering its CPU scheduling priority, Disk I/O priority (IoPriorityVeryLow),
/// and memory priority so foreground applications never stutter or freeze
/// during heavy disk scans or large file deletions.
/// </summary>
internal sealed class BackgroundIoScope : IDisposable
{
    private const int ThreadModeBackgroundBegin = 0x00010000;
    private const int ThreadModeBackgroundEnd = 0x00020000;

    private bool _active;

    public BackgroundIoScope()
    {
        try
        {
            _active = SetThreadPriority(GetCurrentThread(), ThreadModeBackgroundBegin);
        }
        catch
        {
            _active = false;
        }
    }

    public bool IsActive => _active;

    public void Dispose()
    {
        if (!_active)
        {
            return;
        }

        _active = false;
        try
        {
            SetThreadPriority(GetCurrentThread(), ThreadModeBackgroundEnd);
        }
        catch
        {
            // Best-effort restore when leaving background mode.
        }
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetThreadPriority(IntPtr hThread, int nPriority);
}

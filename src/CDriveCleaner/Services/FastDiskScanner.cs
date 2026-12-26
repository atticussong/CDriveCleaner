using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using CDriveCleaner.Models;

namespace CDriveCleaner.Services;

public sealed class FastDiskScanner : IDiskScanner
{
    private const long DeepLargeFolderThresholdBytes = 200L * 1024 * 1024;
    private const int MaxDeepLargeFolders = 80;
    private const int MaxLargestFiles = 60;
    private static readonly int ScanMaxParallelism = Math.Clamp(Environment.ProcessorCount / 2, 2, 4);

    private const uint FileAttributeDirectory = 0x10;
    private const uint FileAttributeReparsePoint = 0x400;
    private const uint FindFirstExLargeFetch = 0x00000002;
    private const int ErrorAccessDenied = 5;
    private static readonly IntPtr InvalidHandleValue = new(-1);

    public DriveSummary GetDriveSummary(string driveRoot)
    {
        var normalizedRoot = NormalizeDriveRoot(driveRoot);
        var driveLetter = normalizedRoot.TrimEnd('\\');

        long totalBytes = 0;
        long freeBytes = 0;

        if (GetDiskFreeSpaceExW(
                normalizedRoot,
                out var freeBytesAvailable,
                out var totalNumberOfBytes,
                out _))
        {
            totalBytes = ClampToSignedLong(totalNumberOfBytes);
            freeBytes = ClampToSignedLong(freeBytesAvailable);
        }

        var volumeLabel = string.Empty;
        try
        {
            var info = new DriveInfo(normalizedRoot);
            if (info.IsReady)
            {
                volumeLabel = info.VolumeLabel ?? string.Empty;
                if (totalBytes == 0)
                {
                    totalBytes = info.TotalSize;
                    freeBytes = info.AvailableFreeSpace;
                }
            }
        }
        catch
        {
            // Ignore drive label lookup errors on restricted or unready volumes.
        }

        return new DriveSummary
        {
            DriveLetter = driveLetter,
            VolumeLabel = volumeLabel,
            TotalBytes = totalBytes,
            FreeBytes = freeBytes
        };
    }

    public List<DriveSummary> GetAllFixedDrives()
    {
        var results = new List<DriveSummary>();
        try
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (drive.DriveType == DriveType.Fixed && drive.IsReady)
                    {
                        results.Add(GetDriveSummary(drive.Name));
                    }
                }
                catch
                {
                    // Skip inaccessible volumes.
                }
            }
        }
        catch
        {
            // Fallback to C: if enumeration fails.
            results.Add(GetDriveSummary(@"C:\"));
        }

        return results;
    }

    public (long Bytes, long FileCount) MeasureDirectory(string path, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
        {
            return (0, 0);
        }

        long totalBytes = 0;
        long fileCount = 0;
        long accessDenied = 0;

        var stack = new Stack<string>();
        stack.Push(ToExtendedPath(path));

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var currentDir = stack.Pop();
            var searchPattern = BuildSearchPattern(currentDir);

            var handle = FindFirstFileExW(
                searchPattern,
                FindexInfoLevels.FindExInfoBasic,
                out var findData,
                FindexSearchOps.FindExSearchNameMatch,
                IntPtr.Zero,
                FindFirstExLargeFetch);

            if (handle == InvalidHandleValue)
            {
                if (Marshal.GetLastWin32Error() == ErrorAccessDenied)
                {
                    accessDenied++;
                }
                continue;
            }

            try
            {
                do
                {
                    var name = findData.cFileName;
                    if (IsDotEntry(name))
                    {
                        continue;
                    }

                    if ((findData.dwFileAttributes & FileAttributeReparsePoint) != 0)
                    {
                        continue;
                    }

                    if ((findData.dwFileAttributes & FileAttributeDirectory) != 0)
                    {
                        stack.Push(CombineExtended(currentDir, name));
                    }
                    else
                    {
                        totalBytes += GetFileSize(in findData);
                        fileCount++;
                    }
                }
                while (FindNextFileW(handle, out findData));
            }
            finally
            {
                FindClose(handle);
            }
        }

        _ = accessDenied;
        return (totalBytes, fileCount);
    }

    public (long Bytes, long FileCount) MeasureMatchingFiles(
        string directory,
        IEnumerable<string> patterns,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            return (0, 0);
        }

        var patternList = patterns
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (patternList.Length == 0)
        {
            return (0, 0);
        }

        var extendedDir = ToExtendedPath(directory);
        var searchPattern = BuildSearchPattern(extendedDir);

        var handle = FindFirstFileExW(
            searchPattern,
            FindexInfoLevels.FindExInfoBasic,
            out var findData,
            FindexSearchOps.FindExSearchNameMatch,
            IntPtr.Zero,
            FindFirstExLargeFetch);

        if (handle == InvalidHandleValue)
        {
            return (0, 0);
        }

        long totalBytes = 0;
        long fileCount = 0;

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

                if (MatchesAnyPattern(name, patternList))
                {
                    totalBytes += GetFileSize(in findData);
                    fileCount++;
                }
            }
            while (FindNextFileW(handle, out findData));
        }
        finally
        {
            FindClose(handle);
        }

        return (totalBytes, fileCount);
    }

    public (long Bytes, long ItemCount) MeasureRecycleBin()
    {
        try
        {
            if (IntPtr.Size == 8)
            {
                var info64 = new SHQUERYRBINFO64 { cbSize = Marshal.SizeOf<SHQUERYRBINFO64>() };
                var hr = SHQueryRecycleBinW64(null, ref info64);
                if (hr == 0)
                {
                    return (Math.Max(0, info64.i64Size), Math.Max(0, info64.i64NumItems));
                }

                info64 = new SHQUERYRBINFO64 { cbSize = Marshal.SizeOf<SHQUERYRBINFO64>() };
                hr = SHQueryRecycleBinW64(@"C:\", ref info64);
                if (hr == 0)
                {
                    return (Math.Max(0, info64.i64Size), Math.Max(0, info64.i64NumItems));
                }
            }
            else
            {
                var info32 = new SHQUERYRBINFO32 { cbSize = Marshal.SizeOf<SHQUERYRBINFO32>() };
                var hr = SHQueryRecycleBinW32(null, ref info32);
                if (hr == 0)
                {
                    return (Math.Max(0, info32.i64Size), Math.Max(0, info32.i64NumItems));
                }
            }
        }
        catch
        {
            // Ignore shell query errors.
        }

        return (0, 0);
    }

    public Task<FullDiskScanResult> ScanFullDriveAsync(
        string rootPath,
        long largeFileThresholdBytes = 100L * 1024 * 1024,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        return Task.Run(() => ScanFullDriveCore(rootPath, largeFileThresholdBytes, progress, ct), ct);
    }

    internal static long MeasureSingleFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return 0;
        }

        var extended = ToExtendedPath(filePath);
        var handle = FindFirstFileExW(
            extended,
            FindexInfoLevels.FindExInfoBasic,
            out var findData,
            FindexSearchOps.FindExSearchNameMatch,
            IntPtr.Zero,
            0);

        if (handle == InvalidHandleValue)
        {
            return 0;
        }

        try
        {
            if ((findData.dwFileAttributes & FileAttributeDirectory) != 0)
            {
                return 0;
            }
            return GetFileSize(in findData);
        }
        finally
        {
            FindClose(handle);
        }
    }

    internal static bool IsReparsePoint(string path)
    {
        try
        {
            var attrs = File.GetAttributes(ToExtendedPath(path));
            return (attrs & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return false;
        }
    }

    internal static string ToExtendedPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return path;
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return path;
        }

        var full = Path.GetFullPath(path);
        if (full.Length > 3)
        {
            full = full.TrimEnd('\\', '/');
        }

        if (full.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return @"\\?\UNC\" + full[2..];
        }

        return @"\\?\" + full;
    }

    internal static string StripExtendedPrefix(string path)
    {
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + path[8..];
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return path[4..];
        }

        return path;
    }

    private FullDiskScanResult ScanFullDriveCore(
        string rootPath,
        long largeFileThresholdBytes,
        IProgress<string>? progress,
        CancellationToken ct)
    {
        using var rootBgIo = new BackgroundIoScope();
        var sw = Stopwatch.StartNew();
        var normalizedRoot = ToExtendedPath(rootPath);
        var displayRoot = StripExtendedPrefix(normalizedRoot);

        long totalScannedBytes = 0;
        long totalFilesScanned = 0;
        long accessDeniedCount = 0;

        var deepLargeFolders = new ConcurrentBag<FolderSizeEntry>();
        var largestFiles = new ConcurrentBag<LargeFileEntry>();
        var topLevelAccumulators = new List<TopLevelAccumulator>();
        var depth2WorkItems = new List<Depth2WorkItem>();

        progress?.Report($"正在初始化扫描 {displayRoot} ...");

        // Depth 0 enumeration
        var depth1Dirs = new List<(string ExtendedPath, string Name)>();
        EnumerateImmediate(
            normalizedRoot,
            largeFileThresholdBytes,
            largestFiles,
            ref totalScannedBytes,
            ref totalFilesScanned,
            ref accessDeniedCount,
            depth1Dirs);

        // Depth 1 enumeration: gather direct files & depth-2 subdirectories for balanced parallelism
        foreach (var (extPath, name) in depth1Dirs)
        {
            ct.ThrowIfCancellationRequested();

            var accumulator = new TopLevelAccumulator(StripExtendedPrefix(extPath), name);
            topLevelAccumulators.Add(accumulator);

            long dirDirectBytes = 0;
            long dirDirectFiles = 0;
            var depth2Dirs = new List<(string ExtendedPath, string Name)>();

            EnumerateImmediate(
                extPath,
                largeFileThresholdBytes,
                largestFiles,
                ref dirDirectBytes,
                ref dirDirectFiles,
                ref accessDeniedCount,
                depth2Dirs);

            accumulator.AddBytes(dirDirectBytes);
            Interlocked.Add(ref totalScannedBytes, dirDirectBytes);
            Interlocked.Add(ref totalFilesScanned, dirDirectFiles);

            foreach (var (d2Ext, d2Name) in depth2Dirs)
            {
                depth2WorkItems.Add(new Depth2WorkItem(d2Ext, d2Name, accumulator));
            }
        }

        var lastProgressTick = Environment.TickCount64;
        var completedUnits = 0;
        var totalUnits = Math.Max(1, depth2WorkItems.Count);

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = ScanMaxParallelism,
            CancellationToken = ct
        };

        Parallel.ForEach(depth2WorkItems, parallelOptions, item =>
        {
            using var bgIo = new BackgroundIoScope();
            ct.ThrowIfCancellationRequested();

            long localDenied = 0;
            var (bytes, files) = ScanTrackedSubtree(
                item.ExtendedPath,
                item.Name,
                depth: 2,
                largeFileThresholdBytes,
                deepLargeFolders,
                largestFiles,
                ref localDenied,
                ct);

            item.Parent.AddBytes(bytes);
            Interlocked.Add(ref totalScannedBytes, bytes);
            Interlocked.Add(ref totalFilesScanned, files);
            if (localDenied > 0)
            {
                Interlocked.Add(ref accessDeniedCount, localDenied);
            }

            var done = Interlocked.Increment(ref completedUnits);
            var now = Environment.TickCount64;
            var prev = Volatile.Read(ref lastProgressTick);
            if (now - prev >= 180 && Interlocked.CompareExchange(ref lastProgressTick, now, prev) == prev)
            {
                progress?.Report(
                    $"正在扫描 ({done}/{totalUnits})：{StripExtendedPrefix(item.ExtendedPath)} · 已统计 {SizeFormatter.Format(Volatile.Read(ref totalScannedBytes))}");
            }
        });

        sw.Stop();

        var finalTotalBytes = Math.Max(0, totalScannedBytes);
        var topFolders = topLevelAccumulators
            .Select(a =>
            {
                var size = a.Bytes;
                return new FolderSizeEntry
                {
                    FullPath = a.FullPath,
                    Name = a.Name,
                    Depth = 1,
                    SizeBytes = size,
                    SharePercent = finalTotalBytes > 0 ? Math.Round(size * 100.0 / finalTotalBytes, 2) : 0
                };
            })
            .OrderByDescending(f => f.SizeBytes)
            .ToList();

        var deepFolders = deepLargeFolders
            .OrderByDescending(f => f.SizeBytes)
            .Take(MaxDeepLargeFolders)
            .Select(f => new FolderSizeEntry
            {
                FullPath = f.FullPath,
                Name = f.Name,
                Depth = f.Depth,
                SizeBytes = f.SizeBytes,
                SharePercent = finalTotalBytes > 0 ? Math.Round(f.SizeBytes * 100.0 / finalTotalBytes, 2) : 0
            })
            .ToList();

        var topFiles = largestFiles
            .OrderByDescending(f => f.SizeBytes)
            .Take(MaxLargestFiles)
            .ToList();

        progress?.Report($"深度扫描完成：共扫描 {totalFilesScanned:N0} 个文件，耗时 {sw.Elapsed.TotalSeconds:N1} 秒。");

        return new FullDiskScanResult
        {
            TotalScannedBytes = finalTotalBytes,
            TotalFilesScanned = totalFilesScanned,
            AccessDeniedCount = accessDeniedCount,
            ElapsedSeconds = Math.Round(sw.Elapsed.TotalSeconds, 2),
            TopLevelFolders = topFolders,
            DeepLargeFolders = deepFolders,
            LargestFiles = topFiles
        };
    }

    private static (long Bytes, long Files) ScanTrackedSubtree(
        string extendedDirPath,
        string dirName,
        int depth,
        long largeFileThresholdBytes,
        ConcurrentBag<FolderSizeEntry> deepLargeFolders,
        ConcurrentBag<LargeFileEntry> largestFiles,
        ref long accessDeniedCount,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        long dirBytes = 0;
        long dirFiles = 0;
        var childDirs = new List<(string ExtendedPath, string Name)>();

        EnumerateImmediate(
            extendedDirPath,
            largeFileThresholdBytes,
            largestFiles,
            ref dirBytes,
            ref dirFiles,
            ref accessDeniedCount,
            childDirs);

        foreach (var (childExtPath, childName) in childDirs)
        {
            ct.ThrowIfCancellationRequested();

            if (depth < 5)
            {
                var (cBytes, cFiles) = ScanTrackedSubtree(
                    childExtPath,
                    childName,
                    depth + 1,
                    largeFileThresholdBytes,
                    deepLargeFolders,
                    largestFiles,
                    ref accessDeniedCount,
                    ct);

                dirBytes += cBytes;
                dirFiles += cFiles;
            }
            else
            {
                var (cBytes, cFiles) = ScanIterativeSubtree(
                    childExtPath,
                    largeFileThresholdBytes,
                    largestFiles,
                    ref accessDeniedCount,
                    ct);

                dirBytes += cBytes;
                dirFiles += cFiles;
            }
        }

        if (depth >= 2 && depth <= 5 && dirBytes >= DeepLargeFolderThresholdBytes)
        {
            deepLargeFolders.Add(new FolderSizeEntry
            {
                FullPath = StripExtendedPrefix(extendedDirPath),
                Name = dirName,
                Depth = depth,
                SizeBytes = dirBytes,
                SharePercent = 0
            });
        }

        return (dirBytes, dirFiles);
    }

    private static (long Bytes, long Files) ScanIterativeSubtree(
        string startExtendedDir,
        long largeFileThresholdBytes,
        ConcurrentBag<LargeFileEntry> largestFiles,
        ref long accessDeniedCount,
        CancellationToken ct)
    {
        long bytes = 0;
        long files = 0;

        var stack = new Stack<string>();
        stack.Push(startExtendedDir);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();

            var currentDir = stack.Pop();
            var searchPattern = BuildSearchPattern(currentDir);

            var handle = FindFirstFileExW(
                searchPattern,
                FindexInfoLevels.FindExInfoBasic,
                out var findData,
                FindexSearchOps.FindExSearchNameMatch,
                IntPtr.Zero,
                FindFirstExLargeFetch);

            if (handle == InvalidHandleValue)
            {
                if (Marshal.GetLastWin32Error() == ErrorAccessDenied)
                {
                    accessDeniedCount++;
                }
                continue;
            }

            try
            {
                string? displayDir = null;

                do
                {
                    var name = findData.cFileName;
                    if (IsDotEntry(name))
                    {
                        continue;
                    }

                    if ((findData.dwFileAttributes & FileAttributeReparsePoint) != 0)
                    {
                        continue;
                    }

                    if ((findData.dwFileAttributes & FileAttributeDirectory) != 0)
                    {
                        stack.Push(CombineExtended(currentDir, name));
                    }
                    else
                    {
                        var size = GetFileSize(in findData);
                        bytes += size;
                        files++;

                        if (size >= largeFileThresholdBytes)
                        {
                            displayDir ??= StripExtendedPrefix(currentDir);
                            largestFiles.Add(new LargeFileEntry
                            {
                                FullPath = Path.Combine(displayDir, name),
                                FileName = name,
                                Directory = displayDir,
                                SizeBytes = size,
                                LastModified = GetLastWriteTime(in findData)
                            });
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

        return (bytes, files);
    }

    private static void EnumerateImmediate(
        string extendedDirPath,
        long largeFileThresholdBytes,
        ConcurrentBag<LargeFileEntry> largestFiles,
        ref long bytes,
        ref long files,
        ref long accessDeniedCount,
        List<(string ExtendedPath, string Name)> childDirs)
    {
        var searchPattern = BuildSearchPattern(extendedDirPath);
        var handle = FindFirstFileExW(
            searchPattern,
            FindexInfoLevels.FindExInfoBasic,
            out var findData,
            FindexSearchOps.FindExSearchNameMatch,
            IntPtr.Zero,
            FindFirstExLargeFetch);

        if (handle == InvalidHandleValue)
        {
            if (Marshal.GetLastWin32Error() == ErrorAccessDenied)
            {
                accessDeniedCount++;
            }
            return;
        }

        try
        {
            string? displayDir = null;

            do
            {
                var name = findData.cFileName;
                if (IsDotEntry(name))
                {
                    continue;
                }

                if ((findData.dwFileAttributes & FileAttributeReparsePoint) != 0)
                {
                    continue;
                }

                if ((findData.dwFileAttributes & FileAttributeDirectory) != 0)
                {
                    childDirs.Add((CombineExtended(extendedDirPath, name), name));
                }
                else
                {
                    var size = GetFileSize(in findData);
                    bytes += size;
                    files++;

                    if (size >= largeFileThresholdBytes)
                    {
                        displayDir ??= StripExtendedPrefix(extendedDirPath);
                        largestFiles.Add(new LargeFileEntry
                        {
                            FullPath = Path.Combine(displayDir, name),
                            FileName = name,
                            Directory = displayDir,
                            SizeBytes = size,
                            LastModified = GetLastWriteTime(in findData)
                        });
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

    private static bool MatchesAnyPattern(string fileName, string[] patterns)
    {
        foreach (var pattern in patterns)
        {
            if (FileSystemName.MatchesSimpleExpression(pattern, fileName, ignoreCase: true))
            {
                return true;
            }
        }
        return false;
    }

    private static string NormalizeDriveRoot(string driveRoot)
    {
        if (string.IsNullOrWhiteSpace(driveRoot))
        {
            return @"C:\";
        }

        var trimmed = driveRoot.Trim();
        if (trimmed.Length == 1 && char.IsLetter(trimmed[0]))
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:\\";
        }

        if (trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:\\";
        }

        var root = Path.GetPathRoot(trimmed);
        if (!string.IsNullOrWhiteSpace(root))
        {
            return root.EndsWith('\\') ? root : root + "\\";
        }

        return @"C:\";
    }

    private static string BuildSearchPattern(string extendedDir)
        => extendedDir.EndsWith('\\') ? extendedDir + "*" : extendedDir + @"\*";

    private static string CombineExtended(string extendedDir, string childName)
        => extendedDir.EndsWith('\\') ? extendedDir + childName : extendedDir + @"\" + childName;

    private static bool IsDotEntry(string name)
        => name.Length == 1 && name[0] == '.'
        || name.Length == 2 && name[0] == '.' && name[1] == '.';

    private static long GetFileSize(in WIN32_FIND_DATAW data)
        => ((long)data.nFileSizeHigh << 32) | data.nFileSizeLow;

    private static DateTime GetLastWriteTime(in WIN32_FIND_DATAW data)
    {
        var ft = ((long)data.ftLastWriteTime.dwHighDateTime << 32) | data.ftLastWriteTime.dwLowDateTime;
        if (ft <= 0)
        {
            return DateTime.MinValue;
        }

        try
        {
            return DateTime.FromFileTime(ft);
        }
        catch
        {
            return DateTime.MinValue;
        }
    }

    private static long ClampToSignedLong(ulong value)
        => value > long.MaxValue ? long.MaxValue : (long)value;

    private sealed class TopLevelAccumulator
    {
        private long _bytes;

        public TopLevelAccumulator(string fullPath, string name)
        {
            FullPath = fullPath;
            Name = name;
        }

        public string FullPath { get; }
        public string Name { get; }
        public long Bytes => Volatile.Read(ref _bytes);

        public void AddBytes(long delta)
        {
            if (delta != 0)
            {
                Interlocked.Add(ref _bytes, delta);
            }
        }
    }

    private readonly record struct Depth2WorkItem(
        string ExtendedPath,
        string Name,
        TopLevelAccumulator Parent);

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

    [StructLayout(LayoutKind.Sequential)]
    private struct SHQUERYRBINFO64
    {
        public int cbSize;
        public long i64Size;
        public long i64NumItems;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct SHQUERYRBINFO32
    {
        public int cbSize;
        public long i64Size;
        public long i64NumItems;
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
    private static extern bool FindNextFileW(
        IntPtr hFindFile,
        out WIN32_FIND_DATAW lpFindFileData);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(IntPtr hFindFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetDiskFreeSpaceExW(
        string lpDirectoryName,
        out ulong lpFreeBytesAvailableToCaller,
        out ulong lpTotalNumberOfBytes,
        out ulong lpTotalNumberOfFreeBytes);

    [DllImport("shell32.dll", EntryPoint = "SHQueryRecycleBinW", CharSet = CharSet.Unicode)]
    private static extern int SHQueryRecycleBinW64(
        string? pszRootPath,
        ref SHQUERYRBINFO64 pSHQueryRBInfo);

    [DllImport("shell32.dll", EntryPoint = "SHQueryRecycleBinW", CharSet = CharSet.Unicode)]
    private static extern int SHQueryRecycleBinW32(
        string? pszRootPath,
        ref SHQUERYRBINFO32 pSHQueryRBInfo);

    #endregion
}

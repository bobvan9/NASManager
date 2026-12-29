using System.Text.RegularExpressions;

namespace NASManager.Services;

public sealed record DiskVolume(string MountPoints, string Device, string FileSystem,
    long TotalBytes, long UsedBytes, long FreeBytes, int UsedPercent, string[] ShareNames)
{
    public string TotalText => FormatSize(TotalBytes);
    public string UsedText => FormatSize(UsedBytes);
    public string FreeText => FormatSize(FreeBytes);
    public string ShareList => ShareNames.Length == 0 ? "-" : string.Join("、", ShareNames);
    public string UsageLevel => UsedPercent switch { >= 90 => "critical", >= 80 => "warning", _ => "normal" };

    public static string FormatSize(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024L * 1024 => $"{bytes / 1024d:0.#} KiB",
        < 1024L * 1024 * 1024 => $"{bytes / 1024d / 1024:0.#} MiB",
        < 1024L * 1024 * 1024 * 1024 => $"{bytes / 1024d / 1024 / 1024:0.#} GiB",
        _ => $"{bytes / 1024d / 1024 / 1024 / 1024:0.#} TiB"
    };
}

public sealed record DiskFailure(string Share, string Path, string Reason);

public sealed record DiskReport(IReadOnlyList<DiskVolume> Volumes, IReadOnlyList<DiskFailure> Failures);

public sealed class DiskService(SambaService samba)
{
    public async Task<DiskReport> GetReportAsync(CancellationToken token = default)
    {
        var shares = await samba.GetSharesAsync(token);
        var groups = GroupDevices(KeepDirectories(CurrentMounts()));
        var failures = new List<DiskFailure>();
        foreach (var share in shares)
        {
            if (string.IsNullOrWhiteSpace(share.Path) || !Path.IsPathFullyQualified(share.Path))
            {
                failures.Add(new DiskFailure(share.Name, share.Path, "共享路径为空或不是绝对路径。"));
                continue;
            }
            var mount = groups.Values.SelectMany(g => g.Mounts)
                .Where(m => FileBrowser.IsInside(m.MountPoint, share.Path))
                .OrderByDescending(m => m.MountPoint.Length).FirstOrDefault();
            if (mount is null)
            {
                failures.Add(new DiskFailure(share.Name, share.Path, "路径不在可统计的磁盘文件系统上，网络与用户态文件系统不读取。"));
                continue;
            }
            groups[mount.DeviceKey].Residents.Add(share);
        }

        var volumes = new List<DiskVolume>();
        foreach (var group in groups.Values)
        {
            var primary = group.Mounts.MinBy(m => m.MountPoint, StringComparer.Ordinal)!;
            try
            {
                var drive = new DriveInfo(primary.MountPoint);
                var total = drive.TotalSize;
                var free = drive.AvailableFreeSpace;
                var used = Math.Max(0, total - free);
                volumes.Add(new DiskVolume(string.Join("、", group.Mounts.Select(m => m.MountPoint).Order(StringComparer.Ordinal)),
                    primary.Device, primary.FileSystem, total, used, free,
                    total <= 0 ? 0 : (int)Math.Ceiling(used * 100d / total),
                    [.. group.Residents.Select(s => s.Name).Order(StringComparer.OrdinalIgnoreCase)]));
            }
            // One unresponsive volume must not blank the rest of the page.
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                failures.AddRange(group.Residents.Select(s => new DiskFailure(s.Name, s.Path, $"文件系统 {primary.MountPoint} 容量读取失败。")));
            }
        }
        return new DiskReport([.. volumes.OrderBy(v => v.MountPoints, StringComparer.Ordinal)],
            [.. failures.OrderBy(f => f.Share, StringComparer.OrdinalIgnoreCase)]);
    }

    public sealed class DiskGroup(string deviceKey, List<DiskMount> mounts)
    {
        public string DeviceKey { get; } = deviceKey;
        public List<DiskMount> Mounts { get; } = mounts;
        public List<SambaShare> Residents { get; } = [];
    }

    // The same filesystem reachable through bind mounts has one device id, so it stays one row.
    public static Dictionary<string, DiskGroup> GroupDevices(List<DiskMount> mounts)
    {
        var groups = new Dictionary<string, DiskGroup>(StringComparer.Ordinal);
        foreach (var mount in mounts)
        {
            if (!groups.TryGetValue(mount.DeviceKey, out var group))
                groups[mount.DeviceKey] = group = new DiskGroup(mount.DeviceKey, []);
            group.Mounts.Add(mount);
        }
        return groups;
    }

    // Docker binds /etc/hosts, /etc/resolv.conf and friends from the host disk. A file as mount point is
    // that kind of bind, not a volume someone can run out of space on.
    public static List<DiskMount> KeepDirectories(List<DiskMount> mounts)
    {
        var kept = new List<DiskMount>();
        foreach (var mount in mounts)
        {
            try
            {
                if ((File.GetAttributes(mount.MountPoint) & FileAttributes.Directory) != 0) kept.Add(mount);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                kept.Add(mount);
            }
        }
        return kept;
    }

    public static List<DiskMount> ParseMounts(string text)
    {
        List<DiskMount> mounts = [];
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var fields = line.Split(' ');
            var separator = Array.IndexOf(fields, "-");
            if (separator < 3 || fields.Length < separator + 3 || fields[2] == "0:0") continue;
            var device = Unescape(fields[separator + 2]);
            // Only block-device-backed files systems: an unreachable NFS/CIFS/FUSE mount would hang statvfs.
            if (!device.StartsWith("/dev/", StringComparison.Ordinal)
                || Regex.IsMatch(Path.GetFileName(device), @"^(loop|zram|ram)[0-9]+$")) continue;
            mounts.Add(new DiskMount(fields[2], device, Unescape(fields[4]), fields[separator + 1]));
        }
        return mounts;
    }

    private static List<DiskMount> CurrentMounts()
    {
        if (OperatingSystem.IsLinux())
        {
            try { return ParseMounts(File.ReadAllText("/proc/self/mountinfo")); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
        }
        List<DiskMount> drives = [];
        foreach (var drive in DriveInfo.GetDrives())
        {
            try { drives.Add(new DiskMount(drive.Name, drive.Name, drive.Name, drive.DriveFormat)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return drives;
    }

    private static string Unescape(string value) => Regex.Replace(value, @"\\(\d{3})",
        match => ((char)Convert.ToInt32(match.Groups[1].Value, 8)).ToString());
}

public sealed record DiskMount(string DeviceKey, string Device, string MountPoint, string FileSystem);

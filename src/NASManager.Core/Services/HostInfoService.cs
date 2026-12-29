using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace NASManager.Services;

public sealed record HostFact(string Label, string Value);

public sealed record HostGauge(string Label, string Value, int Percent, string Level);

public sealed record HostTemperature(string Label, double Celsius)
{
    public string Value => Celsius.ToString("0.#", CultureInfo.InvariantCulture) + " °C";
    public string Level => Celsius switch { >= 90 => "critical", >= 80 => "warning", _ => "normal" };
}

public sealed record HostInfo(
    string Hostname, string Platform, string SystemName, string Kernel, string Architecture,
    string CpuModel, int CpuCores,
    double? Load1, double? Load5, double? Load15,
    long? MemoryTotalBytes, long? MemoryAvailableBytes, long? SwapTotalBytes, long? SwapFreeBytes,
    long? UptimeSeconds, DateTimeOffset Now, IReadOnlyList<HostTemperature> Temperatures, string TemperatureNote)
{
    public IReadOnlyList<HostFact> Facts => BuildFacts();
    public IReadOnlyList<HostGauge> Gauges => BuildGauges();

    private IReadOnlyList<HostFact> BuildFacts()
    {
        List<HostFact> facts = [];
        Add(facts, "主机名", Hostname);
        Add(facts, "系统", SystemName);
        Add(facts, "内核", Kernel);
        Add(facts, "架构", Architecture);
        Add(facts, "平台", Platform);
        Add(facts, "CPU 型号", CpuModel);
        if (CpuCores > 0) Add(facts, "逻辑核心", CpuCores.ToString(CultureInfo.InvariantCulture));
        Add(facts, "平均负载（1/5/15 分钟）", LoadText);
        if (Temperatures.Count == 0) Add(facts, "CPU 温度", TemperatureNote);
        if (UptimeSeconds is > 0)
        {
            var up = UptimeSeconds.Value;
            Add(facts, "运行时长", FormatUptime(up) + $"（起于 {Now.AddSeconds(-up).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)}）");
        }
        Add(facts, "服务器时间", Now.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture));
        Add(facts, "磁盘", DiskSummary);
        return facts;
    }

    private IReadOnlyList<HostGauge> BuildGauges()
    {
        List<HostGauge> gauges = [];
        if (MemoryTotalBytes > 0 && MemoryAvailableBytes is not null)
            gauges.Add(UsageGauge("内存", MemoryTotalBytes.Value - MemoryAvailableBytes.Value, MemoryTotalBytes.Value));
        if (SwapTotalBytes > 0 && SwapFreeBytes is not null)
            gauges.Add(UsageGauge("交换分区", SwapTotalBytes.Value - SwapFreeBytes.Value, SwapTotalBytes.Value));
        foreach (var temperature in Temperatures)
            gauges.Add(new HostGauge("CPU 温度 · " + temperature.Label, temperature.Value,
                (int)Math.Clamp(Math.Round(temperature.Celsius), 0, 100), temperature.Level));
        return gauges;
    }

    public string LoadText => Load1 is null || Load5 is null || Load15 is null ? ""
        : CpuCores > 0
            ? string.Create(CultureInfo.InvariantCulture, $"{Load1:0.00} / {Load5:0.00} / {Load15:0.00}（每核 {Load1 / CpuCores:0.00}）")
            : string.Create(CultureInfo.InvariantCulture, $"{Load1:0.00} / {Load5:0.00} / {Load15:0.00}");

    public string DiskSummary { get; init; } = "";

    private static void Add(List<HostFact> facts, string label, string value)
    {
        if (!string.IsNullOrWhiteSpace(value)) facts.Add(new HostFact(label, value));
    }

    private static HostGauge UsageGauge(string label, long used, long total)
    {
        var percent = total <= 0 ? 0 : (int)Math.Ceiling(Math.Max(0, used) * 100d / total);
        return new HostGauge(label,
            $"{DiskVolume.FormatSize(Math.Max(0, used))} / {DiskVolume.FormatSize(total)}（{percent}%）",
            Math.Clamp(percent, 0, 100),
            percent switch { >= 90 => "critical", >= 80 => "warning", _ => "normal" });
    }

    public static string FormatUptime(long seconds) => seconds switch
    {
        < 60 => $"{seconds} 秒",
        < 3600 => $"{seconds / 60} 分钟",
        < 86400 => $"{seconds / 3600} 小时 {seconds % 3600 / 60} 分钟",
        _ => $"{seconds / 86400} 天 {seconds % 86400 / 3600} 小时"
    };
}

// Everything here comes from /proc and /sys, so the page needs no privileged helper and cannot hang on
// a network filesystem. Values a machine does not expose stay absent instead of showing a placeholder.
public sealed class HostInfoService(TimeProvider time)
{
    private static readonly string[] CpuSensorNames =
    [
        "coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "soc_thermal", "soctherm",
        "x86_pkg_temp", "acpitz", "package-thermal", "cpu0_hotpoint"
    ];

    public HostInfo GetInfo(IReadOnlyList<DiskVolume> volumes)
    {
        var summary = volumes.Count == 0 ? ""
            : $"{volumes.Count} 块 · 共 {DiskVolume.FormatSize(volumes.Sum(v => v.TotalBytes))} · 可用 {DiskVolume.FormatSize(volumes.Sum(v => v.FreeBytes))}";
        return (OperatingSystem.IsLinux() ? ReadLinux() : ReadFallback()) with { DiskSummary = summary };
    }

    private HostInfo ReadLinux()
    {
        var cpuInfo = Read("/proc/cpuinfo") ?? "";
        var memory = ParseMemInfo(Read("/proc/meminfo") ?? "");
        var load = ParseLoadAverage(Read("/proc/loadavg") ?? "");
        var uptime = ParseUptimeSeconds(Read("/proc/uptime") ?? "");
        var temperatures = ReadTemperatures();
        return new HostInfo(
            (Read("/proc/sys/kernel/hostname") ?? Read("/etc/hostname") ?? "").Trim(),
            Platform(),
            ParseOsRelease(Read("/run/host/os-release") ?? Read("/etc/os-release") ?? ""),
            ParseKernel(Read("/proc/version") ?? ""),
            ArchitectureName(),
            ParseCpuModel(cpuInfo),
            CountCpuCores(cpuInfo),
            load.Length == 3 ? load[0] : null, load.Length == 3 ? load[1] : null, load.Length == 3 ? load[2] : null,
            memory.GetValueOrDefault("MemTotal"), memory.GetValueOrDefault("MemAvailable"),
            memory.GetValueOrDefault("SwapTotal"), memory.GetValueOrDefault("SwapFree"),
            uptime, time.GetLocalNow(), temperatures,
            temperatures.Count == 0 ? "无可用传感器（虚拟化环境通常不暴露温度）" : "");
    }

    private HostInfo ReadFallback() => new(Environment.MachineName, "", RuntimeInformation.OSDescription, "",
        ArchitectureName(), "", Environment.ProcessorCount, null, null, null, null, null, null, null, null,
        time.GetLocalNow(), [], "只有 Linux 读取温度传感器");

    private static string Platform()
    {
        var vendor = (Read("/sys/class/dmi/id/sys_vendor") ?? "").Trim();
        var product = (Read("/sys/class/dmi/id/product_name") ?? "").Trim();
        if (product.Length == 0) return vendor;
        return vendor.Length == 0 || product.StartsWith(vendor, StringComparison.OrdinalIgnoreCase) ? product : $"{vendor} {product}";
    }

    private static string ArchitectureName() => RuntimeInformation.OSArchitecture switch
    {
        Architecture.X64 => "x86_64",
        Architecture.X86 => "x86",
        Architecture.Arm64 => "aarch64",
        Architecture.Arm => "arm",
        var other => other.ToString()
    };

    private static List<HostTemperature> ReadTemperatures()
    {
        var found = new List<HostTemperature>();
        foreach (var chip in EnumerateDirectories("/sys/class/hwmon"))
        {
            var name = (Read(Path.Combine(chip, "name")) ?? "").Trim();
            if (Array.IndexOf(CpuSensorNames, name.ToLowerInvariant()) < 0) continue;
            foreach (var input in EnumerateFiles(chip, "temp*_input"))
            {
                var celsius = ParseMilliDegrees(Read(input));
                if (celsius is null) continue;
                var index = Regex.Match(Path.GetFileName(input), @"temp(\d+)_input").Groups[1].Value;
                var label = (Read(Path.Combine(chip, $"temp{index}_label")) ?? "").Trim();
                Add(found, label.Length == 0 ? name : label, celsius.Value);
            }
        }
        foreach (var zone in EnumerateDirectories("/sys/class/thermal"))
        {
            var celsius = ParseMilliDegrees(Read(Path.Combine(zone, "temp")));
            if (celsius is null) continue;
            var type = (Read(Path.Combine(zone, "type")) ?? "").Trim();
            if (Array.IndexOf(CpuSensorNames, type.ToLowerInvariant()) < 0) continue;
            Add(found, type, celsius.Value);
        }
        return found;
    }

    private static void Add(List<HostTemperature> found, string label, double celsius)
    {
        if (found.Any(f => f.Label.Equals(label, StringComparison.OrdinalIgnoreCase)) || found.Count >= 4) return;
        found.Add(new HostTemperature(label, celsius));
    }

    private static IEnumerable<string> EnumerateDirectories(string path)
    {
        try { return Directory.EnumerateDirectories(path).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return []; }
    }

    private static IEnumerable<string> EnumerateFiles(string path, string pattern)
    {
        try { return Directory.EnumerateFiles(path, pattern).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return []; }
    }

    private static string? Read(string path)
    {
        try { return File.ReadAllText(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
    }

    public static string CpuField(string cpuInfo, string key)
    {
        foreach (var line in cpuInfo.Split('\n'))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            if (line[..colon].Trim().Equals(key, StringComparison.OrdinalIgnoreCase)) return line[(colon + 1)..].Trim();
        }
        return "";
    }

    public static string ParseCpuModel(string cpuInfo)
    {
        foreach (var key in new[] { "model name", "Model", "Hardware" })
        {
            var value = CpuField(cpuInfo, key);
            if (value.Length > 0) return value;
        }
        return "";
    }

    public static int CountCpuCores(string cpuInfo) => Regex.Matches(cpuInfo, @"(?m)^processor\s*:").Count;

    public static double[] ParseLoadAverage(string text) => text.Split(' ', StringSplitOptions.RemoveEmptyEntries)
        .Take(3).Select(part => double.TryParse(part, NumberStyles.Float, CultureInfo.InvariantCulture, out var value) ? value : double.NaN)
        .Where(value => !double.IsNaN(value)).ToArray();

    public static Dictionary<string, long> ParseMemInfo(string text)
    {
        var values = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in text.Split('\n'))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var fields = line[(colon + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length == 0 || !long.TryParse(fields[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var amount)) continue;
            var kilobytes = fields.Length < 2 || fields[1].Equals("kB", StringComparison.OrdinalIgnoreCase);
            values[line[..colon].Trim()] = kilobytes ? amount * 1024 : amount;
        }
        return values;
    }

    public static long? ParseUptimeSeconds(string text)
    {
        var first = text.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return double.TryParse(first, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds) && seconds >= 0
            ? (long)seconds
            : null;
    }

    public static string ParseOsRelease(string text)
    {
        var pretty = OsField(text, "PRETTY_NAME");
        if (pretty.Length > 0) return pretty;
        var name = OsField(text, "NAME");
        var version = OsField(text, "VERSION");
        return (name + " " + version).Trim();
    }

    private static string OsField(string text, string key)
    {
        foreach (var line in text.Split('\n'))
        {
            if (!line.StartsWith(key + "=", StringComparison.OrdinalIgnoreCase)) continue;
            var value = line[(key.Length + 1)..].Trim();
            if (value.Length >= 2 && (value[0] == '"' || value[0] == '\'') && value[^1] == value[0]) value = value[1..^1];
            return value;
        }
        return "";
    }

    public static string ParseKernel(string versionText)
    {
        var fields = versionText.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length >= 3 && fields[0] == "Linux" && fields[1] == "version") return fields[2];
        return fields.Length > 0 ? fields[0] : "";
    }

    public static double? ParseMilliDegrees(string? text)
    {
        var trimmed = (text ?? "").Trim();
        if (!long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var milli)) return null;
        var celsius = milli / 1000d;
        return celsius is >= -50 and <= 200 ? Math.Round(celsius, 1) : null;
    }
}

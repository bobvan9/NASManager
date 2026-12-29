using System.Diagnostics;
using System.Text.Json;
using NASManager.Helper;

if (!OperatingSystem.IsLinux())
{
    Console.Error.WriteLine("This helper requires Linux.");
    return 1;
}
return args.Length == 0 ? await RunOnceAsync() : await RunServerAsync(args);

// Request/response contract of the sudo transport: the whole stdin is one JSON document.
static async Task<int> RunOnceAsync()
{
    try
    {
        if (Environment.GetEnvironmentVariable("SUDO_UID") is null)
            throw new InvalidOperationException("Invoke this helper through the configured sudo rule.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var document = JsonDocument.Parse(await HelperSocketServer.ReadRequestAsync(Console.OpenStandardInput(), timeout.Token));
        var action = document.RootElement.GetProperty("action").GetString() ?? "";
        var service = new SystemOperations(ConfigPath());
        var data = await service.ExecuteAsync(action, document.RootElement.GetProperty("payload"));
        Console.WriteLine(JsonSerializer.Serialize(new { ok = true, data }));
        Console.Error.WriteLine($"Completed action={action}");
        return 0;
    }
    catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException
        or JsonException or System.ComponentModel.Win32Exception or KeyNotFoundException or OperationCanceledException)
    {
        Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = ex.Message }));
        Console.Error.WriteLine($"Rejected operation: {ex.Message}");
        return 0;
    }
}

static async Task<int> RunServerAsync(string[] args)
{
    if (args.Length != 2 || args[0] != "serve" || !args[1].StartsWith("--socket=", StringComparison.Ordinal))
    {
        Console.Error.WriteLine("Usage: helper.bin serve --socket=<absolute path>");
        return 2;
    }
    var socketPath = args[1]["--socket=".Length..];
    if (!Path.IsPathFullyQualified(socketPath))
    {
        Console.Error.WriteLine("Usage: helper.bin serve --socket=<absolute path>");
        return 2;
    }
    if (RealUid() != 0)
    {
        Console.Error.WriteLine("The socket service must run as root.");
        return 1;
    }
    try
    {
        var service = new SystemOperations(ConfigPath());
        using var shutdown = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; shutdown.Cancel(); };
        AppDomain.CurrentDomain.ProcessExit += (_, _) => shutdown.Cancel();
        using var server = new HelperSocketServer(socketPath, service.ExecuteAsync);
        // The web container connects as its own group; ownership stays root so only this service can serve.
        File.SetUnixFileMode(socketPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
        Console.Error.WriteLine($"Serving privileged actions on {socketPath}");
        await server.RunAsync(shutdown.Token);
        return 0;
    }
    catch (OperationCanceledException)
    {
        return 0;
    }
    catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or JsonException)
    {
        Console.Error.WriteLine($"Helper service unavailable: {ex.Message}");
        return 1;
    }
}

static uint RealUid()
{
    foreach (var line in File.ReadLines("/proc/self/status"))
        if (line.StartsWith("Uid:", StringComparison.Ordinal))
            return uint.Parse(line.Split('\t')[1]);
    throw new InvalidOperationException("无法读取进程 uid。");
}

static string ConfigPath()
{
    var configured = Environment.GetEnvironmentVariable("NASMANAGER_HELPER_CONFIG");
    if (!string.IsNullOrEmpty(configured)) return configured;
    var exeDir = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule?.FileName ?? "/usr/local/libexec")!;
    return FindConfig(exeDir) ?? throw new InvalidOperationException("未找到 appsettings.json 配置文件。");
}

static string? FindConfig(string startDir)
{
    string? dir = startDir;
    while (dir is not null)
    {
        if (File.Exists(Path.Combine(dir, "appsettings.json")))
            return Path.Combine(dir, "appsettings.json");
        foreach (var sub in new[] { "web", "Web" })
        {
            var candidate = Path.Combine(dir, sub, "appsettings.json");
            if (File.Exists(candidate)) return candidate;
        }
        dir = Path.GetDirectoryName(dir);
    }
    return null;
}

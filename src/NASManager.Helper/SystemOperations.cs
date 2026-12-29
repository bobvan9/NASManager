using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NASManager.Helper;

public sealed class HelperConfiguration
{
    public string ConfigFile { get; set; } = "/etc/samba/smb.conf";
    public string ConfDirectory { get; set; } = "/etc/samba/conf.d";
    public string PrivateConfigFile { get; set; } = "users.conf";
    public string PrivateRoot { get; set; } = "/srv/samba/private";
    public string[] ShareRoots { get; set; } = [];
    public string[] AdminUsers { get; set; } = [];
    public string[] PasswordProtectedUsers { get; set; } = [];
    public int MinimumUserId { get; set; } = 1000;
    public string WebUser { get; set; } = "nasmanager";
    public string SettingsFile { get; set; } = "/etc/nasmanager/settings.json";
    public string EmailFile { get; set; } = "/etc/nasmanager/emails.json";
}

[SupportedOSPlatform("linux")]
public sealed partial class SystemOperations
{
    private readonly HelperConfiguration settings;
    private static readonly JsonSerializerOptions jsonOptions = new() { PropertyNameCaseInsensitive = true };
    private static string StateDirectory
    {
        get
        {
            var env = Environment.GetEnvironmentVariable("NASMANAGER_HELPER_STATE");
            if (!string.IsNullOrEmpty(env)) return env;
            var exeDir = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule?.FileName ?? "/usr/local/libexec");
            return Path.Combine(exeDir!, "state");
        }
    }

    public SystemOperations(string configPath)
    {
        CheckRootOwned(configPath);
        using var document = JsonDocument.Parse(File.ReadAllText(configPath));
        settings = document.RootElement.GetProperty("Samba").Deserialize<HelperConfiguration>(jsonOptions)
            ?? throw new InvalidOperationException("缺少 Samba 配置。");
        var portal = document.RootElement.GetProperty("Portal");
        settings.AdminUsers = portal.GetProperty("AdminUsers").Deserialize<string[]>() ?? [];
        // Both roots can be changed from the settings page; appsettings.json supplies the fallback values.
        settings.PrivateRoot = portal.TryGetProperty("PrivateRoot", out var privateRoot)
            ? privateRoot.GetString() ?? "" : "";
        settings.ShareRoots = portal.TryGetProperty("ShareRoots", out var shareRoots)
            ? shareRoots.Deserialize<string[]>() ?? [] : [];
        if (portal.TryGetProperty("SettingsFile", out var settingsFile) && !string.IsNullOrWhiteSpace(settingsFile.GetString()))
            settings.SettingsFile = settingsFile.GetString()!;
        if (!settings.SettingsFile.StartsWith('/') || settings.SettingsFile.Any(char.IsControl)
            || Path.GetDirectoryName(settings.SettingsFile) is not { Length: > 1 })
            throw new InvalidOperationException("设置文件必须是不带控制字符的绝对路径，且不能直接放在根目录。");
        CheckNoLinks(settings.SettingsFile, requireExists: false);
        if (portal.TryGetProperty("EmailFile", out var emailFile) && !string.IsNullOrWhiteSpace(emailFile.GetString()))
            settings.EmailFile = emailFile.GetString()!;
        if (!settings.EmailFile.StartsWith('/') || settings.EmailFile.Any(char.IsControl)
            || Path.GetDirectoryName(settings.EmailFile) is not { Length: > 1 })
            throw new InvalidOperationException("邮箱文件必须是不带控制字符的绝对路径，且不能直接放在根目录。");
        CheckNoLinks(settings.EmailFile, requireExists: false);
        if (settings.AdminUsers.Length == 0 || settings.AdminUsers.Any(u => !ConfigEditor.ValidUser(u))
            || settings.PasswordProtectedUsers.Any(u => !ConfigEditor.ValidUser(u))
            || !ConfigEditor.ValidUser(settings.WebUser)
            || settings.MinimumUserId < 1000
            || !ConfigFileName(settings.PrivateConfigFile)
            || settings.ShareRoots.Any(p => !p.StartsWith('/') || p.Any(char.IsControl) || p.Contains('=')))
            throw new InvalidOperationException("管理员、用户限制、共享根路径或共享配置文件无效。");
        foreach (var path in new[] { settings.ConfigFile, settings.ConfDirectory }.Concat(settings.ShareRoots))
        {
            if (!path.StartsWith('/') || path.Any(char.IsControl) || path.Contains('='))
                throw new InvalidOperationException("Samba 路径必须为有效绝对路径。");
            CheckNoLinks(path);
        }
        CheckRootOwned(settings.ConfDirectory);
        CheckRootOwned(settings.ConfigFile);
        if (settings.PrivateRoot.Length > 0)
        {
            if (!settings.PrivateRoot.StartsWith('/') || settings.PrivateRoot.Any(char.IsControl)
                || settings.PrivateRoot.Contains('='))
                throw new InvalidOperationException("私有根目录必须为有效绝对路径。");
            CheckNoLinks(settings.PrivateRoot, requireExists: false);
            if (Directory.Exists(settings.PrivateRoot)) CheckRootOwned(settings.PrivateRoot);
        }
        using var reserved = Process.Start(new ProcessStartInfo("/usr/bin/getent")
        {
            ArgumentList = { "passwd", ConfigEditor.DenyAllUser },
            RedirectStandardOutput = true,
            UseShellExecute = false
        }) ?? throw new InvalidOperationException("无法检查保留账户。");
        reserved.StandardOutput.ReadToEnd();
        reserved.WaitForExit();
        if (reserved.ExitCode != 2) throw new InvalidOperationException("保留拒绝账户已存在或账户查询失败：" + ConfigEditor.DenyAllUser);
    }

    public async Task<object> ExecuteAsync(string action, JsonElement payload)
    {
        Directory.CreateDirectory(StateDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        CheckRootOwned(StateDirectory);
        await using var gate = new FileStream(StateDirectory + "/operation.lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        RefreshEditableRoots();
        await RecoverChanges();
        string User() => Required(payload, "user");
        switch (action)
        {
            case "verify": return await Verify(User(), Required(payload, "password"));
            case "snapshot":
                var snapshot = ReadSnapshot();
                await ValidateLoadedShares(snapshot);
                return new { files = snapshot, managedFiles = snapshot.Keys.Where(IsManagedFile).ToArray() };
            case "users":
                var output = await Run("/usr/bin/getent", ["passwd"]);
                return output.Output.Split('\n').Select(line => line.Split(':'))
                    .Where(p => p.Length >= 3 && int.TryParse(p[2], out var uid)
                        && uid >= settings.MinimumUserId && uid < 60000)
                    .Select(p => p[0]).Where(ConfigEditor.ValidUser).Order(StringComparer.OrdinalIgnoreCase).ToArray();
            case "change-password":
                ValidateUser(User());
                ProtectPassword(User());
                if (!await Verify(User(), Required(payload, "oldPassword"))) throw new InvalidOperationException("原密码错误。");
                await SetPassword(User(), Required(payload, "newPassword"), false);
                return "密码修改成功。";
            case "reset-password":
                ValidateUser(User());
                ProtectPassword(User());
                await SetPassword(User(), Required(payload, "password"), false);
                return "密码重置成功。";
            case "add-user": return await AddUser(User(), Required(payload, "password"), payload);
            case "sync-user": return await SyncUser(User(), Required(payload, "password"), payload.GetProperty("enabled").GetBoolean(), payload);
            case "permissions":
                ValidateUser(User());
                await Run("/usr/bin/id", [User()]);
                var files = ReadFiles();
                var changes = new Dictionary<string, string>();
                var requested = payload.GetProperty("permissions").Deserialize<Dictionary<string, string>>()
                    ?? throw new InvalidOperationException("权限输入无效。");
                if (requested.Count == 0) throw new InvalidOperationException("没有选中共享。");
                foreach (var item in requested)
                {
                    var sources = files.Where(f => ConfigEditor.ShareNames(f.Value).Contains(item.Key, StringComparer.OrdinalIgnoreCase)).ToArray();
                    if (sources.Length != 1) throw new InvalidOperationException("共享不存在或名称重复：" + item.Key);
                    var file = sources[0];
                    changes[file.Key] = ConfigEditor.SetPermission(changes.GetValueOrDefault(file.Key, file.Value), item.Key, User(), item.Value);
                }
                await ApplyChanges(changes);
                return "权限已保存，Samba 配置已验证并重载。";
            case "share-permissions": return await SetSharePermissions(Required(payload, "share"), payload.GetProperty("permissions"));
            case "preview-delete":
                ProtectDeletion(User());
                await Run("/usr/bin/id", [User()]);
                EnsureNoReadOnlyBindings(User());
                var original = ReadFiles();
                var removal = ConfigEditor.RemovalChanges(original, User(), settings.PrivateConfigFile);
                return new
                {
                    fingerprint = ConfigEditor.Fingerprint(original, User()),
                    files = removal.Select(f => new { name = f.Key, before = original[f.Key], after = f.Value }).ToArray()
                };
            case "delete-user": return await DeleteUser(User(), Required(payload, "fingerprint"));
            case "set-user-enabled": return await SetUserEnabled(User(), payload.GetProperty("enabled").GetBoolean());
            case "delete-share": return await DeleteShare(Required(payload, "share"),
                payload.TryGetProperty("deleteDirectory", out var flag) && flag.GetBoolean(),
                payload.TryGetProperty("confirmName", out var confirm) ? confirm.GetString() ?? "" : "");
            case "create-share": return await CreateShare(payload);
            case "backup": return await Backup();
            case "audit-log": return await ReadAuditLog(payload);
            case "save-settings": return SaveSettings(payload);
            case "save-email": return SaveEmail(payload);
            default: throw new InvalidOperationException("不支持的操作。");
        }
    }

    private const string LogUnit = "nasmanager";
    private const int LogScanLines = 4000;

    // A container has no systemd unit of its own, so the journal match is chosen from this fixed set
    // instead of being read from configuration.
    private static string[] LogMatch => Environment.GetEnvironmentVariable("NASMANAGER_LOG_MATCH") switch
    {
        "tag" => ["-t", LogUnit],
        "container" => ["CONTAINER_NAME=" + LogUnit],
        _ => ["-u", LogUnit],
    };

    private async Task<object> ReadAuditLog(JsonElement payload)
    {
        var days = BoundedInt(payload, "days", 7, 30);
        var rows = BoundedInt(payload, "rows", 100, 400);
        var scope = Required(payload, "scope");
        if (scope is not ("audit" or "all")) throw new InvalidOperationException("日志范围无效。");
        var keyword = payload.TryGetProperty("keyword", out var value) ? value.GetString() ?? "" : "";
        if (keyword.Length > 64 || keyword.Any(char.IsControl)) throw new InvalidOperationException("关键词过长或含控制字符。");
        // Only values produced here reach journalctl; the keyword is filtered in-process.
        var since = DateTime.Now.AddDays(-days).ToString("yyyy-MM-dd HH:mm:ss");
        var arguments = new List<string>(LogMatch)
        {
            "--no-pager", "--reverse", "--output=short-iso", "--since", since, "--lines=" + LogScanLines
        };
        var (exit, output) = await Run("/usr/bin/journalctl", arguments, allowFailure: true);
        if (exit != 0) throw new InvalidOperationException("journal 读取失败（退出码 " + exit + "）：" + output.Trim());
        var entries = new List<object>();
        var scanned = 0;
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            scanned++;
            var space = line.IndexOf(' ');
            var (time, text) = space < 0 ? ("", line) : (line[..space], line[(space + 1)..]);
            var origin = text.IndexOf("]: ", StringComparison.Ordinal);
            if (origin >= 0) text = text[(origin + 3)..];
            // The console logger indents the message body, so it never starts at column 0.
            text = text.TrimStart();
            if (scope == "audit" && !text.StartsWith("AUDIT ", StringComparison.Ordinal)) continue;
            if (keyword.Length > 0 && !line.Contains(keyword, StringComparison.Ordinal)) continue;
            entries.Add(new { time, text });
            if (entries.Count >= rows) return new { entries, truncated = true, days, scope, keyword };
        }
        return new { entries, truncated = scanned >= LogScanLines, days, scope, keyword };
    }

    private static int BoundedInt(JsonElement payload, string name, int fallback, int maximum)
    {
        if (!payload.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Number) return fallback;
        var number = value.GetInt32();
        return number < 1 ? 1 : Math.Min(number, maximum);
    }

    private async Task<string> SetUserEnabled(string user, bool enabled)
    {
        ProtectAccountModification(user);
        await Run("/usr/sbin/usermod", [enabled ? "-U" : "-L", user]);
        await Run("/usr/bin/smbpasswd", ["-c", settings.ConfigFile, enabled ? "-e" : "-d", user]);
        return enabled ? "用户已启用。" : "用户已禁用。";
    }

    private void ProtectAccountModification(string user)
    {
        ValidateUser(user);
        if (settings.AdminUsers.Contains(user, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("不允许修改管理员账户状态。");
        var record = File.ReadLines("/etc/passwd").Select(l => l.Split(':')).FirstOrDefault(p => p[0] == user);
        if (record is null || !int.TryParse(record[2], out var uid) || uid < settings.MinimumUserId)
            throw new InvalidOperationException("只允许管理本地普通用户。");
    }

    private async Task<string> SetSharePermissions(string share, JsonElement permissions)
    {
        if (string.IsNullOrWhiteSpace(share) || share.Length > 255 || share.Any(char.IsControl))
            throw new InvalidOperationException("共享名称无效。");
        var requested = permissions.Deserialize<Dictionary<string, string>>()
            ?? throw new InvalidOperationException("权限输入无效。");
        if (requested.Count == 0) throw new InvalidOperationException("没有选中用户。");
        var matches = ReadFiles().Where(f => ConfigEditor.ShareNames(f.Value).Contains(share, StringComparer.OrdinalIgnoreCase)).ToArray();
        if (matches.Length != 1) throw new InvalidOperationException("共享不存在，或不在可管理的配置文件中。");
        var file = matches[0];
        var updated = file.Value;
        foreach (var item in requested)
            updated = ConfigEditor.SetPermission(updated, share, item.Key, item.Value);
        if (updated == file.Value) return "权限未变化。";
        await ApplyChanges(new Dictionary<string, string> { [file.Key] = updated });
        return "权限已保存，Samba 配置已验证并重载。";
    }

    private async Task<string> DeleteShare(string share, bool deleteDirectory, string confirmName)
    {
        if (string.IsNullOrWhiteSpace(share) || share.Length > 255 || share.Any(char.IsControl))
            throw new InvalidOperationException("共享名称无效。");
        var matches = ReadFiles().Where(f => ConfigEditor.ShareNames(f.Value).Contains(share, StringComparer.OrdinalIgnoreCase)).ToArray();
        if (matches.Length != 1) throw new InvalidOperationException("共享不存在，或不在可管理的配置文件中。");
        var file = matches[0];
        var updated = ConfigEditor.RemoveSection(file.Value, share);
        if (!ConfigEditor.IncludePaths(file.Value).SequenceEqual(ConfigEditor.IncludePaths(updated), StringComparer.Ordinal))
            throw new InvalidOperationException("共享段中包含 include，不能安全删除。");
        // The directory comes from the config's own path, never from the request.
        var directory = deleteDirectory ? ResolveShareDirectory(file.Value, share) : null;
        if (directory is not null && !string.Equals(confirmName, share, StringComparison.Ordinal))
            throw new InvalidOperationException("删除目录必须输入完全一致的共享名确认。");
        await ApplyChanges(new Dictionary<string, string> { [file.Key] = updated });
        if (directory is null) return "共享配置已删除；实际目录和数据已保留。";
        var removal = await Run("/usr/bin/rm", ["-rf", "--", directory], allowFailure: true);
        if (removal.Exit != 0)
            throw new InvalidOperationException($"共享配置已删除并重载，但目录删除失败（退出码 {removal.Exit}）：{directory}；请人工处理。");
        return $"共享配置和目录 {directory} 已删除。";
    }

    private string ResolveShareDirectory(string content, string share)
    {
        var name = ConfigEditor.ShareNames(content).First(n => string.Equals(n, share, StringComparison.OrdinalIgnoreCase));
        var path = ConfigEditor.SharePaths(content).GetValueOrDefault(name) ?? "";
        var root = settings.ShareRoots.FirstOrDefault(r => string.Equals(Path.Combine(r, name), path, StringComparison.Ordinal))
            ?? throw new InvalidOperationException("只允许删除 Portal.ShareRoots 下与共享同名的目录：" + path);
        if (!Directory.Exists(path)) throw new InvalidOperationException("共享目录不存在：" + path);
        CheckNoLinks(path);
        CheckRootOwned(root);
        return path;
    }

    private async Task<string> CreateShare(JsonElement payload)
    {
        var share = Required(payload, "share");
        var parent = Required(payload, "parent");
        var owner = Required(payload, "owner");
        if (!ConfigEditor.ValidShareName(share)) throw new InvalidOperationException("共享名称无效；请使用字母、数字、下划线或连字符。");
        if (!ConfigEditor.ValidUser(owner)) throw new InvalidOperationException("所有者用户无效。");
        if (!settings.ShareRoots.Contains(parent, StringComparer.Ordinal))
            throw new InvalidOperationException("父目录不在允许的共享根路径中。");
        if (!parent.StartsWith('/') || parent.Any(char.IsControl) || parent.Contains('='))
            throw new InvalidOperationException("父目录路径无效。");
        if (!Directory.Exists(parent)) throw new InvalidOperationException("共享根目录不存在：" + parent);
        CheckNoLinks(parent);
        var path = Path.Combine(parent, share);
        if (path != Path.GetFullPath(path)) throw new InvalidOperationException("共享路径解析异常。");
        if (File.Exists(path) || Directory.Exists(path)) throw new InvalidOperationException("目标路径已存在：" + path);
        var snapshot = ReadSnapshot();
        if (snapshot.Values.SelectMany(ConfigEditor.ShareNames).Contains(share, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("共享名称已存在：" + share);
        var portalFile = Path.GetFullPath(Path.Combine(settings.ConfDirectory, ConfigEditor.PortalShareConfigFile));
        if (!ConfigEditor.IncludesFile(snapshot[Path.GetFullPath(settings.ConfigFile)], portalFile))
            throw new InvalidOperationException("主配置未显式加载门户共享文件，请加入一行 include = " + portalFile + " 后重载 Samba。");
        var portalContent = snapshot.TryGetValue(portalFile, out var loaded) ? loaded : "";
        var section = ConfigEditor.UpsertSection(portalContent,
            ConfigEditor.NewShareSection(share, path, owner, "0644", "0755"));
        const UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
            | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
        Directory.CreateDirectory(path, mode);
        File.SetUnixFileMode(path, mode);
        await Run("/usr/bin/chown", ["root:root", path]);
        try
        {
            await SetShareAcls(path, owner);
            await ApplyChanges(new Dictionary<string, string> { [ConfigEditor.PortalShareConfigFile] = section });
            return $"共享 {share} 已创建，配置段已写入 {ConfigEditor.PortalShareConfigFile}。";
        }
        catch
        {
            if (Directory.Exists(path) && IsDirectoryEmpty(path))
                await Run("/usr/bin/rm", ["-rf", "--", path], allowFailure: true);
            throw;
        }
    }

    private async Task SetShareAcls(string path, string owner)
    {
        await Run("/usr/bin/setfacl", ["-m", $"u:{settings.WebUser}:rwX", path]);
        await Run("/usr/bin/setfacl", ["-m", $"d:u:{settings.WebUser}:rwX", path]);
        await Run("/usr/bin/setfacl", ["-m", $"u:{owner}:rwx", path]);
        await Run("/usr/bin/setfacl", ["-m", $"d:u:{owner}:rwx", path]);
    }

    private static bool IsDirectoryEmpty(string path) => !Directory.EnumerateFileSystemEntries(path).Any();

    private Dictionary<string, string> ReadSnapshot()
    {
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        var visiting = new HashSet<string>(StringComparer.Ordinal);
        var portalPath = Path.GetFullPath(Path.Combine(settings.ConfDirectory, ConfigEditor.PortalShareConfigFile));
        long size = 0;
        void Read(string path)
        {
            path = Path.GetFullPath(path);
            if (visiting.Contains(path)) throw new InvalidOperationException("Samba include 存在循环：" + path);
            if (files.ContainsKey(path)) return;
            if (files.Count >= 128) throw new InvalidOperationException("Samba 配置文件超过 128 个。");
            // Samba ignores a missing include target; the portal file is only created on first share.
            if (path == portalPath && !File.Exists(path) && !Directory.Exists(path)) return;
            CheckRootOwned(path);
            size += new FileInfo(path).Length;
            if (size > 8 * 1024 * 1024) throw new InvalidOperationException("Samba 配置超过 8 MiB 限制。");
            var content = File.ReadAllText(path);
            files.Add(path, content);
            visiting.Add(path);
            foreach (var included in ConfigEditor.IncludePaths(content)) Read(included);
            visiting.Remove(path);
        }
        Read(settings.ConfigFile);
        if (files.Values.SelectMany(ConfigEditor.ShareNames).GroupBy(s => s, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() != 1))
            throw new InvalidOperationException("共享名称重复，请先整理 Samba 配置。");
        return files;
    }

    private Dictionary<string, string> ReadFiles()
    {
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var file in ReadSnapshot())
        {
            if (IsManagedFile(file.Key))
                files.Add(Path.GetFileName(file.Key), file.Value);
        }
        return files;
    }

    private bool IsManagedFile(string path) => path != Path.GetFullPath(settings.ConfigFile)
        && Path.GetDirectoryName(path) == Path.GetFullPath(settings.ConfDirectory)
        && ConfigFileName(Path.GetFileName(path));

    private void EnsureNoReadOnlyBindings(string user)
    {
        var files = ReadSnapshot().Where(f => !IsManagedFile(f.Key)).ToDictionary(f => f.Key, f => f.Value);
        if (ConfigEditor.RemovalChanges(files, user, settings.PrivateConfigFile).Count != 0)
            throw new InvalidOperationException("用户在只读配置中仍有共享授权；请先由管理员处理后再删除用户。");
    }

    private async Task<bool> Verify(string user, string password)
    {
        ValidateUser(user);
        ValidatePassword(password, 1);
        if ((await Run("/usr/bin/id", [user], allowFailure: true)).Exit != 0) return false;
        var account = await Run("/usr/bin/pdbedit", ["-s", settings.ConfigFile, "-L", "-u", user], allowFailure: true);
        if (account.Exit != 0) throw new InvalidOperationException("无法查询 Samba 账户，请检查 passdb 和服务器日志。");
        if (!account.Output.Split('\n').Any(line => line.StartsWith(user + ":", StringComparison.Ordinal))) return false;
        var auth = StateDirectory + "/auth-" + Guid.NewGuid().ToString("N");
        try
        {
            await using (var file = new FileStream(auth, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
            }))
                await file.WriteAsync(Encoding.UTF8.GetBytes($"username = {user}\npassword = {password}\n"));
            var result = await Run("/usr/bin/smbclient", ["//127.0.0.1/IPC$", "-s", settings.ConfigFile, "-A", auth,
                "--option=client signing=mandatory", "-c", "quit"], allowFailure: true);
            if (result.Exit == 0) return true;
            if (result.Output.Contains("NT_STATUS_LOGON_FAILURE") || result.Output.Contains("NT_STATUS_WRONG_PASSWORD")
                || result.Output.Contains("NT_STATUS_ACCOUNT_DISABLED") || result.Output.Contains("NT_STATUS_NO_SUCH_USER")
                || result.Output.Contains("NT_STATUS_ACCESS_DENIED"))
                return false;
            throw new InvalidOperationException("SMB 认证服务异常，请检查 smbd、IPC$ 和 Samba 日志。");
        }
        finally { File.Delete(auth); }
    }

    private async Task SetPassword(string user, string password, bool add)
    {
        ValidatePassword(password, 6);
        var args = new List<string> { "-c", settings.ConfigFile, "-s" };
        if (add) args.Add("-a");
        args.Add(user);
        await Run("/usr/bin/smbpasswd", args, $"{password}\n{password}\n", secret: true);
    }

    private async Task<string> AddUser(string user, string password, JsonElement payload)
    {
        ValidateUser(user);
        ValidatePassword(password, 6);
        if (settings.AdminUsers.Contains(user)) throw new InvalidOperationException("请在服务器上预创建管理账户。");
        if ((await Run("/usr/bin/id", [user], allowFailure: true)).Exit == 0) throw new InvalidOperationException("用户已存在。");
        await Run("/usr/sbin/useradd", ["-m", user]);
        string? privateDirectory = null;
        try
        {
            await SetPassword(user, password, true);
            if (payload.TryGetProperty("privateShare", out var privateShare) && privateShare.ValueKind == JsonValueKind.Object)
            {
                privateDirectory = await CreatePrivateShare(user, privateShare);
                return $"Linux/Samba 用户已创建；已创建个人目录并写入 {settings.PrivateConfigFile}，配置已生效。";
            }
            return "Linux/Samba 用户已创建；未创建共享。";
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            var rollback = new List<string>();
            if (privateDirectory is not null
                && (await Run("/usr/bin/rm", ["-rf", "--", privateDirectory], allowFailure: true)).Exit != 0)
                rollback.Add("个人目录回滚失败");
            if ((await Run("/usr/sbin/userdel", ["-r", user], allowFailure: true)).Exit != 0) rollback.Add("Linux 账户回滚失败");
            throw new InvalidOperationException(ex.Message + (rollback.Count == 0 ? "；已回滚新建账户。" : "；" + string.Join("；", rollback)), ex);
        }
    }

    private async Task<object> SyncUser(string user, string password, bool enabled, JsonElement payload)
    {
        ValidateUser(user);
        ValidatePassword(password, 6);
        var record = File.ReadLines("/etc/passwd").Select(l => l.Split(':')).FirstOrDefault(p => p[0] == user);
        if (record is null)
        {
            if (settings.PasswordProtectedUsers.Contains(user, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException("系统策略禁止修改该账号密码。");
            if (settings.AdminUsers.Contains(user, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException("请在服务器上预创建管理账户。");
            await Run("/usr/sbin/useradd", ["-m", user]);
            string? privateDirectory = null;
            try
            {
                await SetPassword(user, password, true);
                if (!enabled) await SetUserEnabled(user, false);
                JsonElement privateShare = default;
                var createsPrivateShare = payload.TryGetProperty("privateShare", out privateShare)
                    && privateShare.ValueKind == JsonValueKind.Object;
                if (createsPrivateShare) privateDirectory = await CreatePrivateShare(user, privateShare);
                var message = enabled ? "用户已创建并启用。" : "用户已创建并设为禁用。";
                if (privateDirectory is not null)
                    message = (enabled ? "用户已创建并启用" : "用户已创建并设为禁用")
                        + $"；已创建个人目录并写入 {settings.PrivateConfigFile}，配置已生效。";
                return new { user, created = true, enabled, message };
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                var rollback = new List<string>();
                if (privateDirectory is not null)
                {
                    try
                    {
                        var cleanup = ConfigEditor.RemovalChanges(ReadFiles(), user, settings.PrivateConfigFile);
                        await ApplyChanges(cleanup);
                    }
                    catch { rollback.Add("共享配置回滚失败"); }
                    if ((await Run("/usr/bin/rm", ["-rf", "--", privateDirectory], allowFailure: true)).Exit != 0)
                        rollback.Add("个人目录回滚失败");
                }
                if ((await Run("/usr/sbin/userdel", ["-r", user], allowFailure: true)).Exit != 0)
                    rollback.Add("Linux 账户回滚失败");
                throw new InvalidOperationException(ex.Message + (rollback.Count == 0 ? "；已回滚新建账户。" : "；" + string.Join("；", rollback)), ex);
            }
        }
        ProtectPassword(user);
        var isAdmin = settings.AdminUsers.Contains(user, StringComparer.OrdinalIgnoreCase);
        if (!int.TryParse(record[2], out var uid) || (uid < settings.MinimumUserId && !isAdmin))
            throw new InvalidOperationException("只允许同步本地普通用户。");
        if (isAdmin && !enabled) throw new InvalidOperationException("不允许禁用管理员账户。");
        await SetPassword(user, password, !await HasSambaAccount(user));
        if (isAdmin)
            return new { user, created = false, enabled = true, message = "管理员密码已同步，账户保持启用。" };
        await SetUserEnabled(user, enabled);
        return new { user, created = false, enabled, message = enabled ? "用户密码和启用状态已同步。" : "用户密码已同步，账户已禁用。" };
    }

    private async Task<bool> HasSambaAccount(string user)
    {
        var account = await Run("/usr/bin/pdbedit", ["-s", settings.ConfigFile, "-L", "-u", user], allowFailure: true);
        return account.Exit == 0 && account.Output.Split('\n')
            .Any(line => line.StartsWith(user + ":", StringComparison.Ordinal));
    }

    private async Task<string> CreatePrivateShare(string user, JsonElement payload)
    {
        var directoryMode = Mask(payload, "directoryMode", "0700");
        var createMask = Mask(payload, "createMask", "0640");
        var directoryMask = Mask(payload, "directoryMask", "0750");
        if (settings.PrivateRoot.Length == 0)
            throw new InvalidOperationException("尚未配置私有根目录，请先在站点设置中填写并保存。");
        if (!Directory.Exists(settings.PrivateRoot)) throw new InvalidOperationException("私有根目录不存在：" + settings.PrivateRoot);
        CheckRootOwned(settings.PrivateRoot);
        var path = Path.Combine(settings.PrivateRoot, user);
        if (File.Exists(path) || Directory.Exists(path)) throw new InvalidOperationException("个人目录已存在：" + path);
        var mode = (UnixFileMode)Convert.ToInt32(directoryMode, 8);
        var created = false;
        try
        {
            Directory.CreateDirectory(path, mode);
            created = true;
            File.SetUnixFileMode(path, mode);
            await Run("/usr/bin/chown", [user + ":" + user, path]);
            var configPath = Path.Combine(settings.ConfDirectory, settings.PrivateConfigFile);
            var existing = File.Exists(configPath) ? File.ReadAllText(configPath) : "";
            var updated = ConfigEditor.UpsertSection(existing, ConfigEditor.PrivateSection(user, settings.PrivateRoot, createMask, directoryMask));
            await ApplyChanges(new Dictionary<string, string> { [settings.PrivateConfigFile] = updated });
            return path;
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            if (created && (await Run("/usr/bin/rm", ["-rf", "--", path], allowFailure: true)).Exit != 0)
                throw new InvalidOperationException(ex.Message + "；个人目录回滚失败：" + path, ex);
            throw;
        }
    }

    private static string Mask(JsonElement payload, string name, string fallback)
    {
        var value = payload.TryGetProperty(name, out var property) ? property.GetString() : fallback;
        if (value is null || !ConfigEditor.IsMode(value)) throw new InvalidOperationException("权限模式必须是 4 位八进制：" + name);
        return value;
    }

    private async Task<string> DeleteUser(string user, string fingerprint)
    {
        ProtectDeletion(user);
        await Run("/usr/bin/id", [user]);
        EnsureNoReadOnlyBindings(user);
        var files = ReadFiles();
        if (!string.Equals(fingerprint, ConfigEditor.Fingerprint(files, user), StringComparison.Ordinal))
            throw new InvalidOperationException("配置已变化或没有有效预览，请重新预览后确认删除。");
        var changes = ConfigEditor.RemovalChanges(files, user, settings.PrivateConfigFile);
        await ApplyChanges(changes);
        if ((await Run("/usr/bin/smbpasswd", ["-c", settings.ConfigFile, "-x", user], allowFailure: true)).Exit != 0)
        {
            await ApplyChanges(changes.Keys.ToDictionary(k => k, k => files[k]));
            throw new InvalidOperationException("Samba 用户删除失败，已恢复共享配置。");
        }
        if ((await Run("/usr/sbin/userdel", ["-r", user], allowFailure: true)).Exit != 0)
            throw new InvalidOperationException("Samba 用户和共享权限已删除，但 Linux 用户删除失败；请人工处理，不能自动恢复密码。");
        PruneEmail(user);
        return "用户及共享绑定已删除。原私有数据目录保留，避免误删业务数据。";
    }

    private async Task<object> Backup()
    {
        var temp = StateDirectory + "/backup-" + Guid.NewGuid().ToString("N") + ".tar.gz";
        try
        {
            await Run("/usr/bin/tar", ["-czf", temp, "--", settings.ConfigFile, settings.ConfDirectory]);
            if (new FileInfo(temp).Length > 16 * 1024 * 1024) throw new InvalidOperationException("备份包超过 16 MiB 限制。");
            return new { content = Convert.ToBase64String(await File.ReadAllBytesAsync(temp)) };
        }
        finally { File.Delete(temp); }
    }

    private async Task ApplyChanges(Dictionary<string, string> changes)
    {
        var originals = new Dictionary<string, string?>();
        foreach (var key in changes.Keys)
        {
            if (!Regex.IsMatch(key, @"^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.conf$")) throw new InvalidOperationException("配置文件名无效。");
            var path = Path.Combine(settings.ConfDirectory, key);
            if (File.Exists(path)) CheckRootOwned(path);
            originals[key] = File.Exists(path) ? File.ReadAllText(path) : null;
        }
        var journal = StateDirectory + "/pending.json";
        using (var file = new FileStream(journal, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        }))
        {
            JsonSerializer.Serialize(file, originals);
            file.Flush(flushToDisk: true);
        }
        try
        {
            foreach (var change in changes) AtomicWrite(change.Key, change.Value);
            await ValidateLoadedShares(ReadSnapshot());
            await Run("/usr/bin/smbcontrol", ["all", "reload-config"]);
            File.Delete(journal);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            await RecoverChanges();
            throw new InvalidOperationException(ex.Message + "；配置已回滚并重载。", ex);
        }
    }

    private async Task RecoverChanges()
    {
        var journal = StateDirectory + "/pending.json";
        if (!File.Exists(journal)) return;
        CheckRootOwned(journal);
        var originals = JsonSerializer.Deserialize<Dictionary<string, string?>>(File.ReadAllText(journal))
            ?? throw new InvalidOperationException("配置回滚记录无效，请人工恢复。");
        foreach (var original in originals)
        {
            if (!Regex.IsMatch(original.Key, @"^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.conf$"))
                throw new InvalidOperationException("配置回滚记录包含无效文件名。");
            if (original.Value is null) File.Delete(Path.Combine(settings.ConfDirectory, original.Key));
            else AtomicWrite(original.Key, original.Value);
        }
        await Run("/usr/bin/testparm", ["-s", settings.ConfigFile]);
        await Run("/usr/bin/smbcontrol", ["all", "reload-config"]);
        File.Delete(journal);
    }

    private async Task ValidateLoadedShares(Dictionary<string, string> files)
    {
        var effective = ConfigEditor.SharePaths((await Run("/usr/bin/testparm", ["-s", settings.ConfigFile])).Output);
        var portalFile = Path.GetFullPath(Path.Combine(settings.ConfDirectory, ConfigEditor.PortalShareConfigFile));
        foreach (var file in files)
            foreach (var share in ConfigEditor.SharePaths(file.Value))
                if (!share.Value.StartsWith('/') || share.Value.Contains('%')
                    || !effective.TryGetValue(share.Key, out var path) || path != share.Value)
                    throw new InvalidOperationException("共享未被 Samba 主配置正确加载，或路径包含不支持的变量：" + share.Key
                        + (file.Key == portalFile
                            ? "；主配置需要显式一行 include = " + portalFile + "，Samba 不会展开通配 include。"
                            : ""));
    }

    private void AtomicWrite(string name, string content)
    {
        var target = Path.Combine(settings.ConfDirectory, name);
        var mode = File.Exists(target) ? File.GetUnixFileMode(target)
            : UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        WriteFile(target, content, mode);
    }

    private static void WriteFile(string target, string content, UnixFileMode mode)
    {
        var directory = Path.GetDirectoryName(target)!;
        var temp = Path.Combine(directory, ".nasmanager-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var file = new FileStream(temp, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                UnixCreateMode = mode
            }))
            {
                file.Write(Encoding.UTF8.GetBytes(content));
                file.Flush(flushToDisk: true);
            }
            File.SetUnixFileMode(temp, mode);
            File.Move(temp, target, overwrite: true);
        }
        finally { File.Delete(temp); }
    }

    private void ProtectDeletion(string user)
    {
        ValidateUser(user);
        if (settings.AdminUsers.Contains(user, StringComparer.OrdinalIgnoreCase)) throw new InvalidOperationException("不允许删除管理员账户。");
        var record = File.ReadLines("/etc/passwd").Select(l => l.Split(':')).FirstOrDefault(p => p[0] == user);
        if (record is null || !int.TryParse(record[2], out var uid) || uid < settings.MinimumUserId)
            throw new InvalidOperationException("只允许管理本地普通用户，禁止删除系统账户。");
    }
    private void ProtectPassword(string user)
    {
        if (settings.PasswordProtectedUsers.Contains(user, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("系统策略禁止修改该账号密码。");
        var record = File.ReadLines("/etc/passwd").Select(l => l.Split(':')).FirstOrDefault(p => p[0] == user);
        if (record is null)
            throw new InvalidOperationException("用户不存在。");
        if (!int.TryParse(record[2], out var uid) || (uid < settings.MinimumUserId && !settings.AdminUsers.Contains(user)))
            throw new InvalidOperationException("禁止修改系统账户密码。");
    }
    private static string Required(JsonElement payload, string name)
        => payload.GetProperty(name).GetString() ?? throw new InvalidOperationException("缺少字段：" + name);
    private static bool ConfigFileName(string name) => Regex.IsMatch(name, @"^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.conf$");
    private static void ValidateUser(string user)
    {
        if (!ConfigEditor.ValidUser(user)) throw new InvalidOperationException("用户名格式无效。");
    }
    private static void ValidatePassword(string password, int minimum)
    {
        if (password.Length < minimum || password.Length > 1024 || password.Any(char.IsControl))
            throw new InvalidOperationException($"密码必须为 {minimum}-1024 个字符，且不包含换行或控制字符。");
        if (password != password.Trim())
            throw new InvalidOperationException("SMB 认证文件不支持首尾空白密码，请使用不含首尾空白的密码。");
    }
    // The settings page owns the roots now, and the socket helper runs for the lifetime of the container, so
    // every operation re-reads them instead of requiring a helper restart. Missing keys keep appsettings values.
    private void RefreshEditableRoots()
    {
        if (!File.Exists(settings.SettingsFile)) return;
        CheckRootOwned(settings.SettingsFile);
        JsonDocument document;
        try { document = JsonDocument.Parse(File.ReadAllText(settings.SettingsFile)); }
        catch (JsonException ex)
        {
            throw new InvalidOperationException($"设置文件 {settings.SettingsFile} 不是有效的 JSON：" + ex.Message, ex);
        }
        using (document)
        {
            if (!TryGetProperty(document.RootElement, "portal", out var portal)
                || portal.ValueKind != JsonValueKind.Object) return;
            if (TryGetProperty(portal, "privateRoot", out var privateRoot)
                && privateRoot.ValueKind == JsonValueKind.String)
                settings.PrivateRoot = privateRoot.GetString() ?? "";
            if (TryGetProperty(portal, "shareRootsText", out var roots)
                && roots.ValueKind == JsonValueKind.String)
                settings.ShareRoots = ParseShareRoots(roots.GetString());
        }
    }

    private static bool TryGetProperty(JsonElement element, string name, out JsonElement value)
    {
        foreach (var property in element.EnumerateObject())
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        value = default;
        return false;
    }

    private static void CheckNoLinks(string path, bool requireExists = true)
    {
        var current = "/";
        foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            if (!File.Exists(current) && !Directory.Exists(current))
            {
                if (requireExists) throw new InvalidOperationException("目录或文件不存在：" + current);
                continue;
            }
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("管理路径不能包含符号链接：" + current);
        }
    }
    private static void CheckRootOwned(string path)
    {
        CheckNoLinks(path);
        var current = Path.GetFullPath(path);
        while (true)
        {
            using var result = Process.Start(new ProcessStartInfo("/usr/bin/stat")
            {
                ArgumentList = { "-c", "%u", "--", current },
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            }) ?? throw new InvalidOperationException("无法检查配置所有权。");
            var uid = result.StandardOutput.ReadToEnd().Trim();
            result.WaitForExit();
            var mode = File.GetUnixFileMode(current);
            if (result.ExitCode != 0 || uid != "0" || (mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                throw new InvalidOperationException("配置、管理目录及其父目录必须由 root 所有且禁止其他用户写入：" + current);
            if (current == "/") break;
            current = Path.GetDirectoryName(current) ?? "/";
        }
    }
    private static async Task<(int Exit, string Output)> Run(string executable, IEnumerable<string> arguments,
        string? input = null, bool allowFailure = false, bool secret = false)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.Environment.Clear();
        start.Environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin";
        start.Environment["LC_ALL"] = "C";
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("无法启动系统命令。");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        try
        {
            var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
            if (input is not null) await process.StandardInput.WriteAsync(input.AsMemory(), timeout.Token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(timeout.Token);
            var output = (await stdout) + (await stderr);
            if (process.ExitCode != 0 && !allowFailure)
                throw new InvalidOperationException(Path.GetFileName(executable) + " 执行失败（退出码 " + process.ExitCode + "）"
                    + (secret ? "，请检查 Samba 日志。" : "：" + output.Trim()));
            return (process.ExitCode, output);
        }
        catch (OperationCanceledException)
        {
            throw new InvalidOperationException("系统命令超时，请检查操作状态：" + Path.GetFileName(executable));
        }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
    }
}
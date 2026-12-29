using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NASManager.Helper;

// Shape of /etc/nasmanager/settings.json. Fixed property types are the whole security story here: whatever else
// the request carries is dropped, so a browser cannot reach AdminUsers, HelperSocket, PrivateRoot or any other
// deployment-owned Portal key.
public sealed class SettingsFilePayload
{
    public SettingsPortalPayload Portal { get; set; } = new();
}

public sealed class SettingsPortalPayload
{
    public string ServerName { get; set; } = "";
    public string LogoUrl { get; set; } = "";
    public string FaviconUrl { get; set; } = "";
    // Page-owned roots: one absolute path per line, and an empty private root disables private shares.
    public string ShareRootsText { get; set; } = "";
    public string PrivateRoot { get; set; } = "";
}

public sealed partial class SystemOperations
{
    private static readonly JsonSerializerOptions settingsWriteOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        // The file holds Chinese names and hints; escaping them would make it unreadable for anyone inspecting it.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private static readonly Regex EmailPattern = new(
        "^[A-Za-z0-9][A-Za-z0-9._%+\\-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9\\-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9\\-]*[A-Za-z0-9])?)+$",
        RegexOptions.CultureInvariant);

    // Administrator-maintained registry for email password recovery. One address per portal account; an empty
    // address removes the entry. The portal never writes this file itself, so the payload stays this narrow.
    private string SaveEmail(JsonElement payload)
    {
        var user = Required(payload, "user");
        EnsurePortalUser(user);
        var email = (payload.TryGetProperty("email", out var value) ? value.GetString() : null)?.Trim() ?? "";
        if (email.Length > 254 || (email.Length > 0 && !EmailPattern.IsMatch(email)))
            throw new InvalidOperationException("邮箱地址无效。");
        var path = settings.EmailFile;
        EnsureRegistryLocation(path, "邮箱文件");
        var map = ReadEmails(path);
        if (email.Length == 0) map.Remove(user);
        else map[user] = email;
        WriteFile(path, JsonSerializer.Serialize(map, settingsWriteOptions),
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        return email.Length == 0 ? "邮箱已清除。" : "邮箱已保存。";
    }

    private void EnsureRegistryLocation(string path, string label)
    {
        var directory = Path.GetDirectoryName(path)
            ?? throw new InvalidOperationException(label + "路径无效。");
        if (!Directory.Exists(directory))
            Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        CheckRootOwned(directory);
        if (File.Exists(path)) CheckRootOwned(path);
    }

    // Called after a successful account deletion so a recreated user can never inherit the old address.
    private void PruneEmail(string user)
    {
        var path = settings.EmailFile;
        if (!File.Exists(path)) return;
        try
        {
            CheckRootOwned(path);
            var map = ReadEmails(path);
            if (!map.Remove(user)) return;
            WriteFile(path, JsonSerializer.Serialize(map, settingsWriteOptions),
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or JsonException)
        {
            throw new InvalidOperationException("用户已删除，但邮箱记录清理失败，请在用户管理页手动清除：" + ex.Message, ex);
        }
    }

    private static Dictionary<string, string> ReadEmails(string path)
    {
        if (!File.Exists(path)) return new Dictionary<string, string>(StringComparer.Ordinal);
        return JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path), jsonOptions)
            ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    // Same rule as the password pages: an existing local account at or above MinimumUserId, or a configured
    // administrator. Addresses for nonexistent accounts would only confuse the recovery flow later.
    private void EnsurePortalUser(string user)
    {
        ValidateUser(user);
        var record = File.ReadLines("/etc/passwd").Select(l => l.Split(':')).FirstOrDefault(p => p[0] == user);
        if (record is null || !int.TryParse(record[2], out var uid)
            || (uid < settings.MinimumUserId && !settings.AdminUsers.Contains(user, StringComparer.OrdinalIgnoreCase)))
            throw new InvalidOperationException("只能用已存在的门户账户登记邮箱。");
    }

    private string SaveSettings(JsonElement payload)
    {
        var path = settings.SettingsFile;
        var directory = Path.GetDirectoryName(path)
            ?? throw new InvalidOperationException("设置文件路径无效。");
        if (!Directory.Exists(directory))
            Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        CheckRootOwned(directory);
        if (File.Exists(path)) CheckRootOwned(path);
        var draft = payload.Deserialize<SettingsFilePayload>(jsonOptions)
            ?? throw new InvalidOperationException("设置内容无效。");
        ValidateSettings(draft);
        WriteFile(path, JsonSerializer.Serialize(draft, settingsWriteOptions),
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        return "设置已保存，刷新页面后立即生效。";
    }

    private static void ValidateSettings(SettingsFilePayload draft)
    {
        var portal = draft.Portal;
        if (string.IsNullOrWhiteSpace(portal.ServerName) || portal.ServerName.Length > 120 || portal.ServerName.Any(char.IsControl))
            throw new InvalidOperationException("服务器名称需要 1-120 个字符，且不能包含控制字符。");
        if (!AssetPath(portal.LogoUrl) || !AssetPath(portal.FaviconUrl))
            throw new InvalidOperationException("标志与站点图标必须选择站点内的图片。");
        var shareRoots = ParseShareRoots(portal.ShareRootsText);
        if (shareRoots.Length > MaxShareRoots)
            throw new InvalidOperationException($"共享根目录最多 {MaxShareRoots} 个。");
        foreach (var root in shareRoots)
        {
            if (!ValidShareRoot(root))
                throw new InvalidOperationException($"共享根目录“{root}”必须是绝对路径，不能是 /，且不能包含 //、反斜杠、= 或控制字符。");
            if (!Directory.Exists(root))
                throw new InvalidOperationException($"共享根目录不存在或不是目录：{root}");
            CheckNoLinks(root);
        }
        var privateRoot = NormalizeShareRoot((portal.PrivateRoot ?? "").Trim());
        if (privateRoot.Length > 0)
        {
            if (!ValidShareRoot(privateRoot))
                throw new InvalidOperationException($"私有根目录“{privateRoot}”必须是绝对路径，不能是 /，且不能包含 //、反斜杠、= 或控制字符。");
            if (!Directory.Exists(privateRoot))
                throw new InvalidOperationException("私有根目录不存在或不是目录：" + privateRoot);
            CheckRootOwned(privateRoot);
        }
        portal.ShareRootsText = string.Join('\n', shareRoots);
        portal.PrivateRoot = privateRoot;
    }

    private static bool AssetPath(string value) => !string.IsNullOrEmpty(value) && value.StartsWith('/')
        && !value.StartsWith("//", StringComparison.Ordinal) && !value.Contains('\\') && !value.Contains(':')
        && !value.Any(char.IsControl);

    public const int MaxShareRoots = 20;

    private static string[] ParseShareRoots(string? text) => (text ?? "").Split('\n',
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Select(NormalizeShareRoot).Where(value => value.Length > 0)
        .Distinct(StringComparer.Ordinal).ToArray();

    private static string NormalizeShareRoot(string value) => value.Length > 1 ? value.TrimEnd('/') : value;

    private static bool ValidShareRoot(string value) => value.Length is > 1 and <= 400 && value[0] == '/'
        && !value.Contains('\\') && !value.Contains('=') && !value.Contains("//")
        && !value.Any(char.IsControl)
        && !value.Split('/', StringSplitOptions.RemoveEmptyEntries).Any(p => p is "." or "..");
}

using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;

namespace NASManager.Services;

public sealed class PortalSettings
{
    public string ServerName { get; set; } = "Debian NAS";
    public string LogoUrl { get; set; } = "/images/logo.svg";
    public string FaviconUrl { get; set; } = "/favicon.svg";
    public string[] AdminUsers { get; set; } = [];
    // Admin-editable through /Admin/Settings; empty means the private-share feature is off. The deployment value
    // in appsettings.json stays as the fallback for settings files written before this key existed.
    public string PrivateRoot { get; set; } = "/srv/samba/private";
    public string HelperPath { get; set; } = "/srv/nasmanager/helper/helper.bin";
    public string HelperSocket { get; set; } = "";
    public string DataProtectionPath { get; set; } = "/var/lib/nasmanager/keys";
    // Writable by the administrator through /Admin/Settings; see SettingsStore. Written by the helper as root,
    // read by the site as one more configuration layer, so appsettings.json itself never needs editing.
    public string SettingsFile { get; set; } = "/etc/nasmanager/settings.json";
    // Admin-editable through /Admin/Accounts; the helper writes it as root and the site only reads it.
    public string EmailFile { get; set; } = "/etc/nasmanager/emails.json";
    public string[] ShareRoots { get; set; } = [];
    // Admin-editable copy of ShareRoots, one absolute path per line. A single string because array sources merge
    // by index, so the page could never remove an appsettings entry.
    // null means the settings file does not manage roots and the deployment values above stay in force.
    public string? ShareRootsText { get; set; }
    public const int MaxShareRoots = 20;
    public long MaxDownloadBytes { get; set; } = 1024L * 1024 * 1024;
    public long MaxUploadBytes { get; set; } = 256L * 1024 * 1024;
    public const long MaxUploadLimitBytes = 4L * 1024 * 1024 * 1024;
    public int MaxArchiveEntries { get; set; } = 10000;
    // Deployment-owned SMTP credentials for the self-service password recovery. All four values are required
    // together; leaving them empty simply hides the recovery entry and keeps the endpoint off.
    public MailSettings Mail { get; set; } = new();

    public static bool ValidUser(string user) => user != "__nasmanager_no_access__" && Regex.IsMatch(user, "^[a-z_][a-z0-9_-]{0,31}$");
    public static bool ValidShareName(string name) => !string.IsNullOrWhiteSpace(name) && Regex.IsMatch(name, "^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$");
    public bool IsAdmin(string? user) => user is not null && AdminUsers.Contains(user, StringComparer.OrdinalIgnoreCase);

    public static string[] ParseShareRoots(string? text) => (text ?? "").Split('\n',
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Select(NormalizeShareRoot).Where(value => value.Length > 0)
        .Distinct(StringComparer.Ordinal).ToArray();

    // Trailing slashes are noise in Samba paths; "/" itself is left intact so validation can reject it.
    public static string NormalizeShareRoot(string value) => value.Length > 1 ? value.TrimEnd('/') : value;

    // Unix deployments always use '/', but the validation tests and local development run on Windows, where a
    // fully qualified path is the equivalent shape; both must stay free of controls and Samba-breaking '='.
    public static bool ValidShareRoot(string value) => value.Length is > 1 and <= 400
        && !value.Contains('=') && !value.Any(char.IsControl)
        && (value[0] == '/'
            ? !value.Contains("//") && !value.Contains('\\')
                && !value.Split('/', StringSplitOptions.RemoveEmptyEntries).Any(p => p is "." or "..")
            : Path.IsPathFullyQualified(value));

    public void ApplyShareRootsText()
    {
        if (ShareRootsText is not null) ShareRoots = ParseShareRoots(ShareRootsText);
    }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(ServerName) || ServerName.Length > 120
            || ServerName.Any(char.IsControl) || AdminUsers is null || AdminUsers.Any(u => !ValidUser(u))
            || !ValidAsset(LogoUrl) || !ValidAsset(FaviconUrl)
            || PrivateRoot is null || (PrivateRoot.Length > 0 && !ValidShareRoot(PrivateRoot))
            || !ServerPath(HelperPath) || !ServerPath(DataProtectionPath) || !ServerPath(SettingsFile) || !ServerPath(EmailFile)
            || (HelperSocket.Length > 0 && !Path.IsPathRooted(HelperSocket)) || HelperSocket.Any(char.IsControl)
            || ShareRoots is null || ShareRoots.Length > MaxShareRoots || ShareRoots.Any(p => !ValidShareRoot(p))
            || MaxDownloadBytes <= 0 || MaxArchiveEntries <= 0
            || MaxUploadBytes <= 0 || MaxUploadBytes > MaxUploadLimitBytes)
            throw new InvalidOperationException("Portal 配置无效，请检查服务器名、管理员、路径和下载/上传限制。");
        Mail.Validate();
    }

    public static bool ValidEmail(string? value) => value is not null && value.Length <= 254
        && Regex.IsMatch(value, "^[A-Za-z0-9][A-Za-z0-9._%+\\-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9\\-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9\\-]*[A-Za-z0-9])?)+$");

    public static bool ValidAsset(string value) => !string.IsNullOrEmpty(value) && value.StartsWith('/')
        && !value.StartsWith("//") && !value.Contains('\\') && !value.Contains(':') && !value.Any(char.IsControl);

    public static bool ServerPath(string value) => !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl)
        && (value.StartsWith('/') || Path.IsPathFullyQualified(value));
}

public sealed class MailSettings
{
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Security { get; set; } = "ssl";
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string FromAddress { get; set; } = "";
    public string FromName { get; set; } = "NASManager";
    // The mailbox is a second factor held by the user, so an administrator's address would let anyone with that
    // inbox take over the portal. Off by default; the console / another administrator remains the admin path.
    public bool AllowAdminRecovery { get; set; }

    public bool Enabled => Host.Length > 0 && Username.Length > 0 && Password.Length > 0 && FromAddress.Length > 0;
    public bool ImplicitTls => string.Equals(Security, "ssl", StringComparison.OrdinalIgnoreCase);
    public bool UseStartTls => string.Equals(Security, "starttls", StringComparison.OrdinalIgnoreCase);
    public int EffectivePort => Port > 0 ? Port : ImplicitTls ? 465 : UseStartTls ? 587 : 25;

    public void Validate()
    {
        foreach (var (name, value) in new[] { ("Host", Host), ("Username", Username), ("Password", Password),
                     ("FromAddress", FromAddress), ("FromName", FromName), ("Security", Security) })
            if (value.Any(char.IsControl))
                throw new InvalidOperationException($"Portal.Mail.{name} 不能包含控制字符。");
        if (!ImplicitTls && !UseStartTls && !string.Equals(Security, "none", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Portal.Mail.Security 只能是 ssl、starttls 或 none。");
        if (Port is < 0 or > 65535)
            throw new InvalidOperationException("Portal.Mail.Port 必须在 0-65535 之间，0 表示按 Security 取默认端口。");
        if (Host.Length > 0 && (Host.Length > 253 || Host.Contains("://") || Host.Contains('/') || Host.Any(char.IsWhiteSpace)))
            throw new InvalidOperationException("Portal.Mail.Host 只写 SMTP 服务器主机名，不带协议和路径。");
        if (FromAddress.Length > 0 && !PortalSettings.ValidEmail(FromAddress))
            throw new InvalidOperationException("Portal.Mail.FromAddress 必须是有效的邮箱地址。");
        if (FromName.Length > 64)
            throw new InvalidOperationException("Portal.Mail.FromName 最多 64 个字符。");
        var configured = new[] { Host, Username, Password, FromAddress }.Count(v => v.Length > 0);
        if (configured is > 0 and < 4)
            throw new InvalidOperationException(
                "Portal.Mail 需要同时配置 Host、Username、Password 和 FromAddress；全部留空即关闭邮件找回。");
    }
}

public sealed class AdminRequirement : IAuthorizationRequirement;
public sealed class AdminAuthorizationHandler(PortalSettings settings) : AuthorizationHandler<AdminRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, AdminRequirement requirement)
    {
        if (settings.IsAdmin(context.User.Identity?.Name)) context.Succeed(requirement);
        return Task.CompletedTask;
    }
}

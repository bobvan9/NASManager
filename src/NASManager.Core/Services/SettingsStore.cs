using System.Reflection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace NASManager.Services;

// The part of the Portal section the settings page owns. Anything else in Portal (administrators, helper
// socket, Samba config paths, limits) stays deployment-owned and can never be written from the browser.
public sealed class PortalBranding
{
    public string ServerName { get; set; } = "";
    public string LogoUrl { get; set; } = "/images/logo.svg";
    public string FaviconUrl { get; set; } = "/images/logo.svg";
    // One absolute path per line; empty switches the related feature off. See PortalSettings.ShareRootsText.
    public string ShareRootsText { get; set; } = "";
    public string PrivateRoot { get; set; } = "";
}

public sealed class SettingsDraft
{
    public PortalBranding Portal { get; set; } = new();
}

public sealed class SettingsStore(PortalSettings settings, IPrivilegedClient client,
    IConfiguration configuration, ILogger<SettingsStore> logger)
{
    public string FilePath => settings.SettingsFile;

    public async Task SaveAsync(SettingsDraft draft, CancellationToken cancellationToken)
    {
        Validate(draft);
        await client.InvokeAsync("save-settings", new { portal = draft.Portal }, cancellationToken);
        if (configuration is IConfigurationRoot root) root.Reload();
        var portal = configuration.GetSection("Portal").Get<PortalSettings>() ?? new PortalSettings();
        portal.ApplyShareRootsText();
        // The file was validated before it was written, so this only catches a mismatch between the two sides;
        // the running values stay untouched if it ever trips.
        try
        {
            portal.Validate();
        }
        catch (InvalidOperationException ex)
        {
            logger.LogError(ex, "Settings file {Path} no longer validates", FilePath);
            throw new PortalOperationException($"设置已写入 {FilePath}，但校验未通过，当前生效值保持不变；请按服务器提示修正后重新保存。");
        }
        // Pages, the cookie handler and the authorization handler all hold these singletons, so the reloaded
        // values are swapped in place instead of rebuilding the pipeline.
        Apply(portal, settings);
        logger.LogInformation("Portal settings saved to {Path}", FilePath);
    }

    private static void Apply(object source, object target)
    {
        foreach (var property in source.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
            if (property is { CanRead: true, CanWrite: true }) property.SetValue(target, property.GetValue(source));
    }

    private static void Validate(SettingsDraft draft)
    {
        var portal = draft.Portal;
        if (string.IsNullOrWhiteSpace(portal.ServerName) || portal.ServerName.Length > 120 || portal.ServerName.Any(char.IsControl))
            throw new PortalOperationException("服务器名称需要 1-120 个字符，且不能包含控制字符。");
        if (!PortalSettings.ValidAsset(portal.LogoUrl) || !PortalSettings.ValidAsset(portal.FaviconUrl))
            throw new PortalOperationException("标志与站点图标必须选择站点内的图片。");
        var roots = PortalSettings.ParseShareRoots(portal.ShareRootsText);
        if (roots.Length > PortalSettings.MaxShareRoots)
            throw new PortalOperationException($"共享根目录最多 {PortalSettings.MaxShareRoots} 个。");
        var badRoot = roots.FirstOrDefault(r => !PortalSettings.ValidShareRoot(r));
        if (badRoot is not null)
            throw new PortalOperationException(
                $"共享根目录“{badRoot}”必须是绝对路径，不能是 /，且不能包含 //、反斜杠、= 或控制字符。");
        if (portal.PrivateRoot.Length > 0 && !PortalSettings.ValidShareRoot(portal.PrivateRoot))
            throw new PortalOperationException(
                $"私有根目录“{portal.PrivateRoot}”必须是绝对路径，不能是 /，且不能包含 //、反斜杠、= 或控制字符。");
    }
}

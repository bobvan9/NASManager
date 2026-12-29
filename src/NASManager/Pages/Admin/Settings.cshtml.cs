using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

/// <summary>Edits the values the site keeps in Portal.SettingsFile so the deployment config never needs hand-editing.</summary>
public sealed class SettingsModel(ILogger<SettingsModel> logger, SettingsStore store,
    PortalSettings settings, IWebHostEnvironment environment)
    : PortalPage(logger)
{
    private static readonly string[] ImageExtensions = [".svg", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico"];

    [BindProperty] public string ServerName { get; set; } = "";
    [BindProperty] public string LogoUrl { get; set; } = "";
    [BindProperty] public string FaviconUrl { get; set; } = "";
    [BindProperty] public string ShareRootsText { get; set; } = "";
    [BindProperty] public string PrivateRoot { get; set; } = "";

    public string FilePath => store.FilePath;
    public string[] LogoChoices { get; private set; } = [];
    public string? RootsWarning { get; private set; }

    public void OnGet() => Load();

    public async Task<IActionResult> OnPostAsync()
    {
        // Deliberately not calling Load(): the posted values are what gets saved and re-rendered.
        LogoChoices = AvailableImages();
        SettingsDraft draft;
        try
        {
            draft = BuildDraft();
        }
        catch (PortalOperationException ex)
        {
            ModelState.AddModelError("", ex.Message);
            return Page();
        }
        await Attempt(async () =>
        {
            await store.SaveAsync(draft, HttpContext.RequestAborted);
            Message = "设置已保存并立即生效。";
        });
        Audit("save-settings", FilePath, Message ?? "设置保存失败", warning: Message is null);
        if (Message is null) return Page();
        Load();
        return Page();
    }

    // Always seeded from the running singletons, so the form shows what the portal is actually doing; after a
    // failed validation the tag helpers prefer the posted values over these.
    private void Load()
    {
        ServerName = settings.ServerName;
        LogoUrl = settings.LogoUrl;
        FaviconUrl = settings.FaviconUrl;
        ShareRootsText = string.Join('\n', settings.ShareRoots);
        PrivateRoot = settings.PrivateRoot;
        List<string> missing = [];
        if (settings.ShareRoots.Length == 0) missing.Add("共享根目录");
        if (settings.PrivateRoot.Length == 0) missing.Add("私有根目录");
        RootsWarning = missing.Count == 0 ? null
            : "尚未配置" + string.Join("和", missing) + "，相关功能不可用；请在下方“根目录”中填写并保存。";
        LogoChoices = AvailableImages();
    }

    // Uploads are not offered: the site root is read-only in the container build, so only shipped images are safe.
    private string[] AvailableImages()
    {
        var files = string.IsNullOrEmpty(environment.WebRootPath) ? [] : environment.WebRootFileProvider
            .GetDirectoryContents("images")
            .Where(f => !f.IsDirectory && ImageExtensions.Contains(Path.GetExtension(f.Name), StringComparer.OrdinalIgnoreCase))
            .Select(f => "/images/" + f.Name)
            .ToList();
        foreach (var current in new[] { settings.LogoUrl, settings.FaviconUrl })
            if (!files.Contains(current, StringComparer.Ordinal)) files.Add(current);
        return [.. files.Order(StringComparer.OrdinalIgnoreCase)];
    }

    // Fields the browser omits arrive as null, so every value goes through Text instead of trusting the
    // property initializers.
    private SettingsDraft BuildDraft() => new()
    {
        Portal = new PortalBranding
        {
            ServerName = Text(ServerName).Trim(),
            LogoUrl = Text(LogoUrl).Trim(),
            FaviconUrl = Text(FaviconUrl).Trim(),
            ShareRootsText = string.Join('\n', PortalSettings.ParseShareRoots(Text(ShareRootsText))),
            PrivateRoot = PortalSettings.NormalizeShareRoot(Text(PrivateRoot).Trim())
        }
    };

    private static string Text(string? value) => value ?? "";
}

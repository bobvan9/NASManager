using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class BrowserModel(SambaService samba, FileBrowser browser, ILogger<BrowserModel> logger) : PortalPage(logger)
{
    [BindProperty(SupportsGet = true)] public string Share { get; set; } = "";
    [BindProperty(SupportsGet = true)] public string Relative { get; set; } = "";
    [BindProperty] public string[] Selected { get; set; } = [];
    public IReadOnlyList<SambaShare> Shares { get; set; } = [];
    public IReadOnlyList<BrowserEntry> Entries { get; set; } = [];
    public string Parent => Relative.Contains('/') ? Relative[..Relative.LastIndexOf('/')] : "";

    private async Task<SambaShare> SelectedShare()
    {
        Shares = await samba.GetAllowedSharesAsync(CurrentUser, HttpContext.RequestAborted, false);
        if (Share.Length == 0) Share = Shares.FirstOrDefault()?.Name ?? "";
        return Shares.FirstOrDefault(s => s.Name == Share)
            ?? throw new PortalOperationException("没有可访问的共享，或无权访问所选共享。");
    }

    public async Task OnGetAsync() => await Attempt(async () =>
    {
        var share = await SelectedShare();
        Entries = browser.List(share.Path, Relative);
    });

    public async Task<IActionResult> OnGetDownloadAsync(string file)
    {
        FileStream? stream = null;
        var ok = await Attempt(async () =>
        {
            var share = await SelectedShare();
            stream = browser.OpenDownload(share.Path, file);
        });
        if (!ok || stream is null) { Response.StatusCode = 400; return Page(); }
        return new FileStreamResult(stream, "application/octet-stream") { FileDownloadName = Path.GetFileName(file), EnableRangeProcessing = true };
    }

    public async Task<IActionResult> OnPostArchiveAsync()
    {
        FileStream? stream = null;
        var ok = await Attempt(async () =>
        {
            var share = await SelectedShare();
            stream = await browser.CreateArchiveAsync(share.Path, Selected, HttpContext.RequestAborted);
        });
        if (!ok || stream is null) { await OnGetAsync(); return Page(); }
        return File(stream, "application/zip", $"samba_{DateTime.UtcNow:yyyyMMdd_HHmmss}.zip");
    }
}

using NASManager.Services;

namespace NASManager.Pages;

public sealed class AdminHostModel(ILogger<AdminHostModel> logger, DiskService disks, HostInfoService host) : PortalPage(logger)
{
    public DiskReport? Report { get; private set; }
    public HostInfo? Info { get; private set; }

    public async Task OnGetAsync()
    {
        DiskReport? report = null;
        await Attempt(async () => report = await disks.GetReportAsync(HttpContext.RequestAborted));
        Report = report;
        await Attempt(async () => { Info = host.GetInfo(report?.Volumes ?? []); });
    }
}

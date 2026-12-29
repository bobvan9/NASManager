using NASManager.Services;

namespace NASManager.Pages;

public sealed class SharesModel(SambaService samba, ILogger<SharesModel> logger) : PortalPage(logger)
{
    public IReadOnlyList<SambaShare> Shares { get; set; } = [];
    public async Task OnGetAsync() => await Attempt(async () => Shares = await samba.GetSharesAsync(HttpContext.RequestAborted));
}

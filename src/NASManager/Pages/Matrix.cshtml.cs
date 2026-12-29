using NASManager.Services;

namespace NASManager.Pages;

public sealed class MatrixModel(SambaService samba, ILogger<MatrixModel> logger) : PortalPage(logger)
{
    public IReadOnlyList<SambaShare> Shares { get; set; } = [];
    public string[] Tokens { get; set; } = [];
    public async Task OnGetAsync() => await Attempt(async () =>
    {
        Shares = await samba.GetSharesAsync(HttpContext.RequestAborted);
        Tokens = Shares.SelectMany(s => s.ValidUsers.Concat(s.WriteUsers))
            .Where(t => t != "__nasmanager_no_access__" && (t.Length == 0 || t[0] is not ('@' or '+')))
            .Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).ToArray();
    });
}

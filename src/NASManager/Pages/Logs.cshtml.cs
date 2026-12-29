using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class LogsModel(IPrivilegedClient client, ILogger<LogsModel> logger) : PortalPage(logger)
{
    public const int MaxRows = 400;

    [BindProperty(SupportsGet = true)] public int Days { get; set; } = 7;
    [BindProperty(SupportsGet = true)] public string Scope { get; set; } = "audit";
    [BindProperty(SupportsGet = true)] public string Keyword { get; set; } = "";

    public IReadOnlyList<LogEntry> Entries { get; set; } = [];
    public bool Truncated { get; set; }
    public int EffectiveDays { get; set; } = 7;
    public string EffectiveScope { get; set; } = "audit";

    public sealed record LogEntry(string Time, string Text);

    public async Task<IActionResult> OnGetAsync()
    {
        // The query string is user input: fall back to the defaults instead of showing an empty or misleading page.
        var days = Days is >= 1 and <= 30 ? Days : 7;
        var scope = Scope == "all" ? "all" : "audit";
        await Attempt(async () =>
        {
            var data = await client.InvokeAsync("audit-log", new { days, rows = MaxRows, scope, keyword = Keyword }, HttpContext.RequestAborted);
            EffectiveDays = data.GetProperty("days").GetInt32();
            EffectiveScope = data.GetProperty("scope").GetString() ?? scope;
            Truncated = data.GetProperty("truncated").GetBoolean();
            Entries = [.. data.GetProperty("entries").EnumerateArray()
                .Select(e => new LogEntry(e.GetProperty("time").GetString() ?? "", e.GetProperty("text").GetString() ?? ""))];
        });
        return Page();
    }
}

using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed record ShareOverview(SambaShare Share, string WriteText, string WriteTitle, string ReadText, string ReadTitle, string Search)
{
    public bool HasAccess => WriteText.Length > 0 || ReadText.Length > 0;
}

public sealed class AdminSharesModel(ILogger<AdminSharesModel> logger, IPrivilegedClient client, SambaService samba, PortalSettings portal)
    : AdminPageModel(logger, client, samba, portal)
{
    private const int OverviewNameLimit = 5;
    [BindProperty(SupportsGet = true)] public string ShareName { get; set; } = "";
    [BindProperty] public bool DeleteShareDirectory { get; set; }
    [BindProperty] public string ShareConfirmName { get; set; } = "";
    [BindProperty] public List<PermissionChoice> Permissions { get; set; } = [];

    public SambaShare? SelectedShare => Shares.FirstOrDefault(s => s.CanManage && string.Equals(s.Name, ShareName, StringComparison.OrdinalIgnoreCase));

    public IReadOnlyList<ShareOverview> Overview { get; private set; } = [];

    public async Task OnGetAsync()
    {
        await Load();
        if (!string.IsNullOrEmpty(ShareName) && SelectedShare is null)
            ModelState.AddModelError("", "共享不存在，或不在可管理的配置文件中。");
    }

    // Both the GET and every failed POST re-render the editor, so it is rebuilt from the freshly loaded share.
    protected override Task LoadedAsync()
    {
        var share = SelectedShare;
        Permissions = share is null ? [] : [.. Users.Select(u => new PermissionChoice { Name = u, Level = share.Permission(u) })];
        Overview = [.. Shares.Select(Describe)];
        return Task.CompletedTask;
    }

    private ShareOverview Describe(SambaShare share)
    {
        var write = new List<string>();
        var read = new List<string>();
        foreach (var user in Users)
        {
            var level = share.Permission(user);
            if (level == "write") write.Add(user);
            else if (level == "read") read.Add(user);
        }
        var search = string.Join(' ', new[] { share.Name, share.Path, share.SourceFile }.Concat(write).Concat(read));
        return new(share, Compact(write), string.Join(" ", write), Compact(read), string.Join(" ", read), search);
    }

    private static string Compact(IReadOnlyList<string> names) => names.Count switch
    {
        0 => "",
        <= OverviewNameLimit => string.Join("、", names),
        _ => string.Join("、", names.Take(OverviewNameLimit)) + $" 等 {names.Count} 人"
    };

    public async Task<IActionResult> OnPostAsync()
    {
        // Empty form fields bind as null, not as the property initializer.
        var confirm = ShareConfirmName?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(ShareName) || ShareName.Length > 255 || ShareName.Any(char.IsControl))
            ModelState.AddModelError("", "共享名称无效。");
        if (DeleteShareDirectory && !string.Equals(confirm, ShareName, StringComparison.Ordinal))
            ModelState.AddModelError("", "删除目录需要输入完全一致的共享名作为确认。");
        if (!ModelState.IsValid) return await Invalid();
        return await Execute("delete-share",
            new { share = ShareName, deleteDirectory = DeleteShareDirectory, confirmName = confirm }, ShareName);
    }

    public async Task<IActionResult> OnPostPermissionsAsync()
    {
        // A malformed Permissions.Index list binds null items.
        Permissions = [.. Permissions.Where(p => p is not null)];
        if (string.IsNullOrWhiteSpace(ShareName) || ShareName.Length > 255 || ShareName.Any(char.IsControl))
            ModelState.AddModelError("", "共享名称无效。");
        if (Permissions.Count == 0 || Permissions.Any(p => string.IsNullOrEmpty(p.Name) || p.Level is not ("none" or "read" or "write"))
            || Permissions.GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() > 1))
            ModelState.AddModelError("", "权限输入无效或没有用户。");
        else if (Permissions.Any(p => !PortalSettings.ValidUser(p.Name)))
            ModelState.AddModelError("", "用户名格式无效；请使用小写 Linux 用户名。");
        if (!ModelState.IsValid) return await Invalid();
        return await Execute("share-permissions", new
        {
            share = ShareName,
            permissions = Permissions.ToDictionary(p => p.Name, p => p.Level)
        }, ShareName);
    }
}

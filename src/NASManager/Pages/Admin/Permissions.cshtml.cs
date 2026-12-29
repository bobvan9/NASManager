using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class PermissionsModel(ILogger<PermissionsModel> logger, IPrivilegedClient client, SambaService samba, PortalSettings portal)
    : AdminPageModel(logger, client, samba, portal)
{
    [BindProperty] public List<PermissionChoice> Permissions { get; set; } = [];

    public Dictionary<string, Dictionary<string, string>> UserPermissions { get; set; } = new();

    public async Task OnGetAsync() => await Load();

    public async Task<IActionResult> OnPostAsync()
    {
        ValidateUser();
        // A malformed Permissions.Index list binds null items.
        Permissions = [.. Permissions.Where(p => p is not null)];
        if (Permissions.Count == 0 || Permissions.Any(p => string.IsNullOrEmpty(p.Name) || p.Level is not ("none" or "read" or "write"))
            || Permissions.GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() > 1))
            ModelState.AddModelError("", "权限输入无效或未选中共享。");
        if (!ModelState.IsValid) return await Invalid();
        return await Execute("permissions", new
        {
            user = TargetUser,
            permissions = Permissions.ToDictionary(p => p.Name, p => p.Level)
        }, TargetUser);
    }

    // Both the GET and every failed POST re-render the matrix, so it is rebuilt from the freshly loaded shares.
    protected override Task LoadedAsync()
    {
        var managed = Shares.Where(s => s.CanManage).ToArray();
        Permissions = [.. managed.Select(s => new PermissionChoice { Name = s.Name, Level = s.Permission(TargetUser) })];
        UserPermissions = Users.ToDictionary(u => u, u => managed.ToDictionary(s => s.Name, s => s.Permission(u)));
        return Task.CompletedTask;
    }
}

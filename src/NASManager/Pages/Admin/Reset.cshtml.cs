using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class ResetModel(ILogger<ResetModel> logger, IPrivilegedClient client, SambaService samba,
    PortalSettings portal) : AdminPageModel(logger, client, samba, portal)
{
    public async Task OnGetAsync() => await Load();

    public async Task<IActionResult> OnPostAsync()
    {
        if (ValidatePassword()) return await Execute("reset-password", new { user = TargetUser, password = Password }, TargetUser);
        ClearPasswords();
        await Load();
        return Page();
    }
}

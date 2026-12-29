using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class CreateShareModel(ILogger<CreateShareModel> logger, IPrivilegedClient client, SambaService samba,
    PortalSettings settings) : AdminPageModel(logger, client, samba, settings)
{
    [BindProperty] public string NewShareName { get; set; } = "";
    [BindProperty] public string NewShareParent { get; set; } = "";
    public string[] ShareRoots { get; } = settings.ShareRoots;

    public async Task<IActionResult> OnPostAsync()
    {
        if (!PortalSettings.ValidShareName(NewShareName))
            ModelState.AddModelError("", "共享名称无效；请使用字母、数字、下划线或连字符，不以数字开头。");
        if (string.IsNullOrWhiteSpace(NewShareParent) || !ShareRoots.Contains(NewShareParent, StringComparer.Ordinal))
            ModelState.AddModelError("", "父目录无效或不在允许的共享根路径中。");
        if (!ModelState.IsValid) return Page();
        return await Execute("create-share", new { share = NewShareName, parent = NewShareParent, owner = CurrentUser }, NewShareName);
    }
}

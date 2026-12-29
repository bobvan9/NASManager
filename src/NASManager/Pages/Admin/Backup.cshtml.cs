using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class BackupModel(ILogger<BackupModel> logger, IPrivilegedClient client, SambaService samba, PortalSettings portal)
    : AdminPageModel(logger, client, samba, portal)
{
    public async Task<IActionResult> OnPostAsync()
    {
        byte[]? content = null;
        await Attempt(async () =>
        {
            var data = await Client.InvokeAsync("backup", cancellationToken: HttpContext.RequestAborted);
            content = Convert.FromBase64String(data.GetProperty("content").GetString()
                ?? throw new PortalOperationException("备份响应无效。"));
        });
        if (content is not null) return File(content, "application/gzip", $"samba_config_{DateTime.UtcNow:yyyyMMdd_HHmmss}.tar.gz");
        return Page();
    }
}

using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed record DeleteFilePreview(string Name, string Before, string After);

public sealed class DeleteUserModel(ILogger<DeleteUserModel> logger, IPrivilegedClient client, SambaService samba,
    PortalSettings settings) : AdminPageModel(logger, client, samba, settings)
{
    [BindProperty] public string Fingerprint { get; set; } = "";
    public List<DeleteFilePreview> Preview { get; } = [];
    public bool PreviewReady { get; set; }

    public async Task<IActionResult> OnPostPreviewAsync()
    {
        if (!ValidateUser()) return Page();
        await Attempt(async () =>
        {
            var result = await Client.InvokeAsync("preview-delete", new { user = TargetUser }, HttpContext.RequestAborted);
            Fingerprint = result.GetProperty("fingerprint").GetString() ?? throw new PortalOperationException("预览响应无效。");
            foreach (var file in result.GetProperty("files").EnumerateArray())
                Preview.Add(new(file.GetProperty("name").GetString()!, file.GetProperty("before").GetString()!, file.GetProperty("after").GetString()!));
            PreviewReady = true;
            ModelState.Remove(nameof(Fingerprint));
            Message = $"已生成 {TargetUser} 的删除预览，共 {Preview.Count} 个配置文件将变化。";
        });
        return Page();
    }

    public async Task<IActionResult> OnPostDeleteAsync()
    {
        if (!ValidateUser()) return Page();
        if (PortalSettings.IsAdmin(TargetUser)) ModelState.AddModelError("", "不允许删除管理员账户。");
        if (Fingerprint?.Length != 64 || !Fingerprint.All(Uri.IsHexDigit))
            ModelState.AddModelError("", "请先预览删除影响。");
        if (!ModelState.IsValid) return Page();
        return await Execute("delete-user", new { user = TargetUser, fingerprint = Fingerprint }, TargetUser);
    }
}

using System.Text.Json;
using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class PermissionChoice
{
    public string Name { get; set; } = "";
    public string Level { get; set; } = "none";
}

/// <summary>Shared loading, validation and execution for every page under 高级管理.</summary>
public abstract class AdminPageModel(ILogger logger, IPrivilegedClient client, SambaService samba,
    PortalSettings portalSettings) : PortalPage(logger)
{
    [BindProperty(SupportsGet = true)] public string TargetUser { get; set; } = "";
    [BindProperty] public string Password { get; set; } = "";
    [BindProperty] public string ConfirmPassword { get; set; } = "";
    public string[] Users { get; set; } = [];
    public IReadOnlyList<SambaShare> Shares { get; set; } = [];
    protected IPrivilegedClient Client { get; } = client;
    protected PortalSettings PortalSettings { get; } = portalSettings;

    // Every page that offers a user or share picker re-reads both lists after a mutation.
    protected async Task Load()
    {
        await Attempt(async () => Users = await samba.GetUsersAsync(HttpContext.RequestAborted));
        await Attempt(async () => Shares = await samba.GetSharesAsync(HttpContext.RequestAborted));
        await LoadedAsync();
    }

    protected virtual Task LoadedAsync() => Task.CompletedTask;

    protected bool ValidateUser()
    {
        if (!PortalSettings.ValidUser(TargetUser)) ModelState.AddModelError("", "用户名格式无效；请使用小写 Linux 用户名。");
        return ModelState.IsValid;
    }

    protected bool ValidatePassword()
    {
        ValidateUser();
        if (Password.Length < 6 || Password.Length > 1024 || Password.Any(char.IsControl))
            ModelState.AddModelError("", "密码必须为 6–1024 个字符，且不含控制字符。");
        if (Password != ConfirmPassword) ModelState.AddModelError("", "两次输入的新密码不一致。");
        return ModelState.IsValid;
    }

    protected void ClearPasswords()
    {
        Password = ConfirmPassword = "";
        ModelState.Remove(nameof(Password));
        ModelState.Remove(nameof(ConfirmPassword));
    }

    protected async Task<IActionResult> Execute(string action, object payload, string auditTarget)
    {
        await Attempt(async () =>
        {
            JsonElement data = await Client.InvokeAsync(action, payload, HttpContext.RequestAborted);
            Message = data.GetString() ?? "系统操作已完成。";
            Audit(action, auditTarget, Message);
        });
        ClearPasswords();
        await Load();
        return Page();
    }

    protected async Task<IActionResult> Invalid()
    {
        await Load();
        return Page();
    }
}

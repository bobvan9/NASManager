using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class AccountsModel(ILogger<AccountsModel> logger, IPrivilegedClient client, SambaService samba, EmailBook emailBook,
    PortalSettings portal) : AdminPageModel(logger, client, samba, portal)
{
    [BindProperty] public string RecoveryEmail { get; set; } = "";
    public IReadOnlyDictionary<string, string> Emails { get; private set; } = new Dictionary<string, string>();

    public string? ManageUser => !string.IsNullOrEmpty(TargetUser)
        ? Users.FirstOrDefault(u => string.Equals(u, TargetUser, StringComparison.OrdinalIgnoreCase)) : null;
    public string? ManageEmail => ManageUser is not null && Emails.TryGetValue(ManageUser, out var email) ? email : null;

    public async Task OnGetAsync()
    {
        await Load();
        if (ManageUser is not null && ManageEmail is not null) RecoveryEmail = ManageEmail;
    }

    public async Task<IActionResult> OnPostEnableUserAsync() => await SetUserEnabled(true);
    public async Task<IActionResult> OnPostDisableUserAsync() => await SetUserEnabled(false);

    public async Task<IActionResult> OnPostEmailAsync()
    {
        if (!ValidateUser()) return await Invalid();
        var email = (RecoveryEmail ?? "").Trim();
        if (email.Length > 0 && !PortalSettings.ValidEmail(email))
            ModelState.AddModelError("", "邮箱需要是有效的地址；留空表示清除。");
        if (!ModelState.IsValid) return await Invalid();
        return await Execute("save-email", new { user = TargetUser, email }, TargetUser);
    }

    public async Task<IActionResult> OnPostResetPasswordAsync()
    {
        if (!ValidateUser()) { ClearPasswords(); return await Invalid(); }
        if (!ValidatePassword()) { ClearPasswords(); return await Invalid(); }
        return await Execute("reset-password", new { user = TargetUser, password = Password }, TargetUser);
    }

    protected override async Task LoadedAsync()
    {
        Emails = await Task.FromResult(emailBook.ReadAll());
    }

    private async Task<IActionResult> SetUserEnabled(bool enabled)
    {
        if (!ValidateUser()) return await Invalid();
        return await Execute("set-user-enabled", new { user = TargetUser, enabled }, TargetUser);
    }
}

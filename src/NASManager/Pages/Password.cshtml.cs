using System.ComponentModel.DataAnnotations;
using NASManager.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class PasswordModel(IPrivilegedClient client, ILogger<PasswordModel> logger) : PortalPage(logger)
{
    [BindProperty, Required] public string OldPassword { get; set; } = "";
    [BindProperty, Required, StringLength(1024, MinimumLength = 6)] public string NewPassword { get; set; } = "";
    [BindProperty, Compare(nameof(NewPassword))] public string ConfirmPassword { get; set; } = "";

    public void OnGet() { }

    // password.js sends Accept: application/json; a plain submit of the same handler still re-renders the page,
    // so verifying the old password works with scripting disabled.
    public async Task<IActionResult> OnPostVerifyAsync()
    {
        var (code, message) = string.IsNullOrEmpty(OldPassword) ? (-2, "请输入原密码。")
            : await CheckOldPasswordAsync();
        if (Request.Headers.Accept.ToString().Contains("application/json", StringComparison.OrdinalIgnoreCase))
            return VerifyResult(code, message);
        ModelState.Clear();
        if (code == 100) Message = "原密码验证成功；提交修改时仍会重新验证。";
        else ModelState.AddModelError("", message);
        ClearPasswords();
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid) { ClearPasswords(); return Page(); }
        var success = await Attempt(async () =>
            await client.InvokeAsync("change-password", new { user = CurrentUser, oldPassword = OldPassword, newPassword = NewPassword },
                HttpContext.RequestAborted));
        ClearPasswords();
        if (!success) return Page();
        Audit("change-password", CurrentUser, "密码已修改，会话已退出。");
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return RedirectToPage("/Index");
    }

    private async Task<(int Code, string Message)> CheckOldPasswordAsync()
    {
        try
        {
            var verified = await client.InvokeAsync("verify", new { user = CurrentUser, password = OldPassword }, HttpContext.RequestAborted);
            return verified.GetBoolean()
                ? (100, "校验通过：原密码正确，可设置新密码")
                : (2, "校验失败：SMB 原密码输入错误");
        }
        catch (Exception ex) when (ex is PortalOperationException or IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Password verification failed for {User}; trace {Trace}", CurrentUser, HttpContext.TraceIdentifier);
            return (99, ex is PortalOperationException ? ex.Message : "校验异常，请检查服务器日志。");
        }
    }

    private IActionResult VerifyResult(int code, string message) => new JsonResult(new { code, msg = message, traceId = (string?)null });

    private void ClearPasswords()
    {
        OldPassword = NewPassword = ConfirmPassword = "";
        foreach (var key in new[] { nameof(OldPassword), nameof(NewPassword), nameof(ConfirmPassword) })
        {
            if (ModelState.TryGetValue(key, out var state))
                foreach (var error in state.Errors) ModelState.AddModelError("", error.ErrorMessage);
            ModelState.Remove(key);
        }
    }
}

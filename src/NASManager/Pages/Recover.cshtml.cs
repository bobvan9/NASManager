using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

/// <summary>Self-service password recovery: registered mailbox + emailed code, then the privileged reset.</summary>
public sealed class RecoverModel(ILogger<RecoverModel> logger, PortalSettings settings, EmailBook emailBook, RecoveryCodes codes, IEmailSender email, IPrivilegedClient client) : PortalPage(logger)
{
    private const string GenericSent = "如果该账号已登记邮箱，验证码已发送。";

    [BindProperty] public string Username { get; set; } = "";
    [BindProperty] public string Code { get; set; } = "";
    [BindProperty] public string Password { get; set; } = "";
    [BindProperty] public string ConfirmPassword { get; set; } = "";
    public bool Stage2 { get; set; }
    public string? RegisteredEmail { get; private set; }
    public string? SentTo { get; private set; }

    private bool Unavailable => !settings.Mail.Enabled;
    public IActionResult OnGet() => Unavailable ? NotFound() : Page();

    // Step 1: look the account up and show its registered mailbox before anything is sent.
    public IActionResult OnPostLookupAsync()
    {
        if (Unavailable) return NotFound();
        var user = NormalizeUser();
        if (!PortalSettings.ValidUser(user))
        {
            ModelState.AddModelError("", "请输入正确的用户名。");
            return Page();
        }
        if (!emailBook.ReadAll().TryGetValue(user, out var address))
        {
            // Nothing can be sent, so say it plainly instead of leaving the user waiting for a code.
            ModelState.AddModelError("", "该账号尚未登记找回邮箱，请联系管理员在「用户管理」页添加后重试。");
            return Page();
        }
        if (Excluded(user))
        {
            // Registered but excluded from self-service: answer exactly like an ordinary send.
            Message = GenericSent;
            Stage2 = true;
            return Page();
        }
        RegisteredEmail = address;
        return Page();
    }

    // Step 2: the visitor has seen the address and asked for the code.
    public async Task<IActionResult> OnPostSendAsync()
    {
        if (Unavailable) return NotFound();
        var user = NormalizeUser();
        if (!PortalSettings.ValidUser(user))
        {
            ModelState.AddModelError("", "请输入正确的用户名。");
            return Page();
        }
        if (!emailBook.ReadAll().TryGetValue(user, out var address))
        {
            ModelState.AddModelError("", "该账号尚未登记找回邮箱，请联系管理员在「用户管理」页添加后重试。");
            return Page();
        }
        if (Excluded(user))
        {
            Message = GenericSent;
            Stage2 = true;
            return Page();
        }
        Stage2 = true;
        if (!codes.TryIssue(user, ClientIp, out var code, out var retry))
        {
            ModelState.AddModelError("", $"验证码发送过于频繁，请 {retry} 秒后再试。");
            return Page();
        }
        try
        {
            await email.SendAsync(address, code, HttpContext.RequestAborted);
        }
        catch (Exception ex) when (ex is PortalOperationException or IOException or TaskCanceledException)
        {
            codes.CancelIssue(user, ClientIp);
            Audit("recover-code", user, "邮件发送失败。", warning: true);
            ModelState.AddModelError("", ex is PortalOperationException ? ex.Message : "邮件服务暂时不可达，请稍后重试或联系管理员。");
            return Page();
        }
        Audit("recover-code", user, "验证码已发送。");
        Message = "验证码已发送。";
        SentTo = address;
        return Page();
    }

    public async Task<IActionResult> OnPostConfirmAsync()
    {
        if (Unavailable) return NotFound();
        var user = NormalizeUser();
        Stage2 = true;
        if (EligibleEmail(user) is { } address) SentTo = address;
        ValidatePassword();
        if (!ModelState.IsValid) return Page();
        var verdict = codes.Verify(user, (Code ?? "").Trim());
        if (verdict != RecoveryCodes.VerifyResult.Ok)
        {
            Audit("recover-failed", user,
                verdict == RecoveryCodes.VerifyResult.Wrong ? "验证码错误。" : "验证码缺失或已过期。", warning: true);
            ModelState.AddModelError("", "验证码不正确或已过期，请重新获取。");
            return Page();
        }
        if (!await Attempt(async () =>
                await client.InvokeAsync("reset-password", new { user, password = Password }, HttpContext.RequestAborted)))
        {
            Audit("password-recover", user, Message ?? "密码重置失败。", warning: true);
            return Page();
        }
        Audit("password-recover", user, "邮箱验证码找回密码成功。");
        Password = ConfirmPassword = "";
        return RedirectToPage("/Index", new { recovered = 1 });
    }

    private string NormalizeUser()
    {
        var user = (Username ?? "").Trim();
        Username = user;
        return user;
    }

    private bool Excluded(string user) =>
        settings.IsAdmin(user) && !settings.Mail.AllowAdminRecovery;

    // The registry only contains accounts the helper has confirmed, so it doubles as the existence test.
    private string? EligibleEmail(string user) =>
        PortalSettings.ValidUser(user) && !Excluded(user) && emailBook.ReadAll().TryGetValue(user, out var address)
            ? address : null;

    private void ValidatePassword()
    {
        Password ??= "";
        ConfirmPassword ??= "";
        if (Password.Length < 6 || Password.Length > 1024 || Password.Any(char.IsControl))
            ModelState.AddModelError("", "密码必须为 6–1024 个字符，且不含控制字符。");
        if (Password != ConfirmPassword) ModelState.AddModelError("", "两次输入的新密码不一致。");
    }
}
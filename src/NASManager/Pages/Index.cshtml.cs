using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using NASManager.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class IndexModel(SambaService samba, PortalSettings settings, ILogger<IndexModel> logger) : PortalPage(logger)
{
    [BindProperty, Required, RegularExpression("^[a-z_][a-z0-9_-]{0,31}$")]
    public string Username { get; set; } = "";
    [BindProperty, Required, StringLength(1024)]
    public string Password { get; set; } = "";

    public bool RecoveryEnabled => settings.Mail.Enabled;
    public bool Recovered => Request.Query["recovered"] == "1";

    // 登录后直接落在文件浏览器。
    public IActionResult OnGet() => User.Identity?.IsAuthenticated == true ? RedirectToPage("/Browser") : Page();

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid) return Page();
        var success = false;
        try
        {
            if (!await Attempt(async () => success = await samba.VerifyAsync(Username, Password, HttpContext.RequestAborted)))
                return Page();
            if (!success)
            {
                Audit("login-failed", Username, "用户名或密码错误。", warning: true);
                ModelState.AddModelError("", "用户名或密码错误。");
                return Page();
            }
            var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, Username)],
                CookieAuthenticationDefaults.AuthenticationScheme));
            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal,
                new AuthenticationProperties { IsPersistent = true });
            Audit("login", Username, "登录成功。");
            return RedirectToPage("/Browser");
        }
        finally
        {
            Password = "";
            ModelState.Remove(nameof(Password));
        }
    }
}

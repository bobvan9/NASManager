using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Logging;

namespace NASManager.Services;

public abstract class PortalPage(ILogger logger) : PageModel
{
    public string? Message { get; set; }
    public string CurrentUser => User.Identity?.Name ?? throw new InvalidOperationException("登录用户不存在。");

    // nginx is the only trusted proxy, so X-Forwarded-For yields the real client address.
    protected string ClientIp => HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    /// <summary>One greppable line per audited operation: journalctl -u nasmanager -g AUDIT.</summary>
    protected void Audit(string action, string target, string result, bool warning = false) =>
        AuditLog.Write(logger, User.Identity?.Name, ClientIp, action, target, result, warning);

    protected async Task<bool> Attempt(Func<Task> operation)
    {
        try { await operation(); return true; }
        catch (Exception ex) when (ex is PortalOperationException or IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Portal request failed for {User}; trace {Trace}", User.Identity?.Name, HttpContext.TraceIdentifier);
            ModelState.AddModelError("", ex is PortalOperationException ? ex.Message : "文件访问失败，请检查目录、权限和服务器日志。");
            return false;
        }
    }
}

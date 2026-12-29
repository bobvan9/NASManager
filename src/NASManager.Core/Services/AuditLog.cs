using Microsoft.Extensions.Logging;

namespace NASManager.Services;

/// <summary>One greppable line per audited operation: journalctl -u nasmanager -g AUDIT.</summary>
public static class AuditLog
{
    private static readonly EventId AuditEvent = new(1, "Audit");
    private const string Template = "AUDIT actor={Actor} ip={Ip} action={Action} target={Target} result={Result}";

    public static void Write(ILogger logger, string? actor, string? ip, string action, string target, string result,
        bool warning = false)
    {
        actor = string.IsNullOrEmpty(actor) ? "anonymous" : actor;
        ip = string.IsNullOrEmpty(ip) ? "unknown" : ip;
        target = string.IsNullOrEmpty(target) ? "-" : target;
        if (warning) logger.LogWarning(AuditEvent, Template, actor, ip, action, target, result);
        else logger.LogInformation(AuditEvent, Template, actor, ip, action, target, result);
    }
}

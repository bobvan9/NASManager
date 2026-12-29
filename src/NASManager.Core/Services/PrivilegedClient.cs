using System.Diagnostics;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace NASManager.Services;

public sealed class PortalOperationException(string message, bool agentUnavailable = false) : Exception(message)
{
    public bool AgentUnavailable { get; } = agentUnavailable;
}

public interface IPrivilegedClient
{
    Task<JsonElement> InvokeAsync(string action, object? payload = null, CancellationToken cancellationToken = default);
}

public sealed class PrivilegedClient(PortalSettings settings, ILogger<PrivilegedClient> logger) : IPrivilegedClient
{
    private static readonly string[] Mutations =
    [
        "add-user", "delete-user", "permissions", "share-permissions", "reset-password", "change-password",
        "delete-share", "create-share", "set-user-enabled", "save-settings", "save-email", "sync-user"
    ];

    public async Task<JsonElement> InvokeAsync(string action, object? payload = null, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsLinux())
            throw new PortalOperationException("该操作需要 Debian/Samba 环境；Windows 仅支持开发和离线测试。");
        var isMutation = Mutations.Contains(action, StringComparer.Ordinal);
        var request = JsonSerializer.Serialize(new { action, payload });
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(isMutation ? CancellationToken.None : cancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(10));
        try
        {
            var output = settings.HelperSocket.Length > 0
                ? await HelperSocket.RequestAsync(settings.HelperSocket, request, timeout.Token)
                : await RunHelperProcessAsync(action, request, timeout.Token);
            return Interpret(action, output);
        }
        catch (OperationCanceledException) when (isMutation || !cancellationToken.IsCancellationRequested)
        {
            throw new PortalOperationException("系统操作超时；请检查服务器日志和实际操作状态后再重试。");
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or JsonException or IOException or SocketException)
        {
            logger.LogError(ex, "Unable to invoke privileged action {Action}", action);
            throw new PortalOperationException(settings.HelperSocket.Length > 0
                ? "系统辅助程序不可用，请检查 nasmanager-helper 服务的状态与日志。"
                : "系统辅助程序不可用或响应无效，请检查 sudoers、辅助程序和服务器日志。");
        }
    }

    private async Task<string> RunHelperProcessAsync(string action, string request, CancellationToken token)
    {
        var start = new ProcessStartInfo("/usr/bin/sudo")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add("-n");
        start.ArgumentList.Add("--");
        start.ArgumentList.Add(settings.HelperPath);
        using var process = new Process { StartInfo = start };
        var started = false;
        try
        {
            process.Start();
            started = true;
            var outputTask = process.StandardOutput.ReadToEndAsync(token);
            var errorTask = process.StandardError.ReadToEndAsync(token);
            await process.StandardInput.WriteAsync(request.AsMemory(), token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(token);
            var error = await errorTask;
            if (process.ExitCode != 0)
            {
                logger.LogError("Privileged action {Action} failed (exit {Exit}): {Error}", action, process.ExitCode, error);
                throw new PortalOperationException("系统辅助程序调用失败，请检查 sudoers、辅助程序和服务器日志。");
            }
            return await outputTask;
        }
        finally
        {
            if (started && !process.HasExited) process.Kill(entireProcessTree: true);
        }
    }

    private JsonElement Interpret(string action, string output)
    {
        using var document = JsonDocument.Parse(output);
        var result = document.RootElement;
        if (!result.GetProperty("ok").GetBoolean())
        {
            var message = result.GetProperty("error").GetString() ?? "系统操作失败。";
            logger.LogWarning("Privileged action {Action} rejected: {Message}", action, message);
            throw new PortalOperationException(message);
        }
        logger.LogInformation("Privileged action {Action} completed", action);
        return result.GetProperty("data").Clone();
    }
}

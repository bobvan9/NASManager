using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using Microsoft.Extensions.Logging;

namespace NASManager.Services;

public interface IEmailSender
{
    bool Enabled { get; }
    Task SendAsync(string address, string code, CancellationToken cancellationToken);
}

/// <summary>
/// Minimal SMTP client (implicit TLS, STARTTLS or plain) so recovery works with any mailbox while the project
/// keeps its no-NuGet rule. Only the commands one short verification mail needs are implemented.
/// </summary>
public sealed class SmtpEmailSender(PortalSettings settings, ILogger<SmtpEmailSender> logger) : IEmailSender
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    public bool Enabled => settings.Mail.Enabled;

    public async Task SendAsync(string address, string code, CancellationToken cancellationToken)
    {
        var mail = settings.Mail;
        if (!mail.Enabled) throw new PortalOperationException("邮件服务未配置。");
        if (!PortalSettings.ValidEmail(address)) throw new PortalOperationException("收件邮箱无效。");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        var token = timeout.Token;
        var host = Dns.GetHostName();
        if (host.Length == 0 || host.Any(c => c <= ' ' || c > '~')) host = "nasmanager";
        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(mail.Host, mail.EffectivePort, token);
            Stream stream = client.GetStream();
            if (mail.ImplicitTls) stream = await SecureAsync(stream, mail.Host, token);
            var session = new Session(stream);
            await session.ExpectAsync("服务器问候", [220], token);
            await session.CommandAsync($"EHLO {host}", [250], token);
            if (mail.UseStartTls)
            {
                await session.CommandAsync("STARTTLS", [220], token);
                stream = await SecureAsync(stream, mail.Host, token);
                session = new Session(stream);
                await session.CommandAsync($"EHLO {host}", [250], token);
            }
            await session.CommandAsync("AUTH LOGIN", [334], token);
            await session.CommandAsync(Convert.ToBase64String(Encoding.UTF8.GetBytes(mail.Username)), [334], token);
            await session.CommandAsync(Convert.ToBase64String(Encoding.UTF8.GetBytes(mail.Password)), [235], token);
            await session.CommandAsync($"MAIL FROM:<{mail.FromAddress}>", [250], token);
            await session.CommandAsync($"RCPT TO:<{address}>", [250, 251], token);
            await session.CommandAsync("DATA", [354], token);
            await session.PayloadAsync(Compose(mail, address, code), token);
            await session.ExpectAsync("邮件正文", [250], token);
            await session.CommandAsync("QUIT", [221], token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogError("SMTP conversation with {Host}:{Port} timed out", mail.Host, mail.EffectivePort);
            throw new PortalOperationException("邮件服务响应超时，请稍后重试或联系管理员。");
        }
        catch (SmtpFailure ex)
        {
            // The server response is a diagnostic for the journal; the browser only gets a generic line.
            logger.LogError("SMTP {Step} rejected with {Response}", ex.Step, ex.Response);
            throw new PortalOperationException("邮件发送失败，请稍后重试或联系管理员。");
        }
        catch (Exception ex) when (ex is SocketException or IOException or AuthenticationException)
        {
            logger.LogError(ex, "SMTP connection to {Host}:{Port} failed", mail.Host, mail.EffectivePort);
            throw new PortalOperationException("邮件服务暂时不可达，请稍后重试或联系管理员。");
        }
    }

    private static async Task<Stream> SecureAsync(Stream stream, string host, CancellationToken token)
    {
        var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, token);
        return ssl;
    }

    private static string Compose(MailSettings mail, string address, string code)
    {
        var subject = "=?UTF-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{mail.FromName} 密码重置验证码")) + "?=";
        var body = $"您好：\r\n\r\n有人在 {mail.FromName} 门户为账户申请重置密码，验证码为：\r\n\r\n{code}\r\n\r\n"
            + "验证码 5 分钟内有效，且只能使用一次。如果这不是您本人的操作，请忽略此邮件，密码不会被修改。\r\n";
        var message = new StringBuilder()
            .Append("From: ").Append(FromHeader(mail)).Append("\r\n")
            .Append("To: <").Append(address).Append(">\r\n")
            .Append("Subject: ").Append(subject).Append("\r\n")
            .Append("Date: ").Append(DateTimeOffset.UtcNow.ToString("ddd, dd MMM yyyy HH:mm:ss 'GMT'", CultureInfo.InvariantCulture)).Append("\r\n")
            .Append("Message-ID: <").Append(Guid.NewGuid().ToString("N")).Append("@nasmanager.local>\r\n")
            .Append("MIME-Version: 1.0\r\n")
            .Append("Content-Type: text/plain; charset=utf-8\r\n")
            .Append("Content-Transfer-Encoding: base64\r\n")
            .Append("\r\n");
        // Base64 never contains a dot at line start, so no SMTP dot-stuffing is needed for the body.
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(body));
        for (var i = 0; i < encoded.Length; i += 76)
            message.Append(encoded, i, Math.Min(76, encoded.Length - i)).Append("\r\n");
        return message.Append(".\r\n").ToString();
    }

    private static string FromHeader(MailSettings mail)
    {
        const string specials = "<>\"();:,@[\\]";
        var name = mail.FromName;
        var plain = name.Length > 0 && name.All(c => c > ' ' && c < (char)127 && !specials.Contains(c));
        if (name.Length == 0) return mail.FromAddress;
        var display = plain ? name : "=?UTF-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes(name)) + "?=";
        return $"{display} <{mail.FromAddress}>";
    }

    private sealed class SmtpFailure(string step, string response) : Exception($"{step}: {response}")
    {
        public string Step { get; } = step;
        public string Response { get; } = response;
    }

    private sealed class Session(Stream stream)
    {
        public async Task CommandAsync(string command, int[] codes, CancellationToken token)
        {
            await PayloadAsync(command + "\r\n", token);
            await ExpectAsync(command.Split(' ')[0], codes, token);
        }

        public Task PayloadAsync(string text, CancellationToken token)
            => stream.WriteAsync(Encoding.UTF8.GetBytes(text), token).AsTask();

        public async Task ExpectAsync(string step, int[] codes, CancellationToken token)
        {
            while (true)
            {
                var line = await ReadLineAsync(token);
                if (line.Length < 3 || !int.TryParse(line[..3], out var code) || !codes.Contains(code))
                    throw new SmtpFailure(step, line);
                if (line.Length == 3 || line[3] == ' ') return;
            }
        }

        private async Task<string> ReadLineAsync(CancellationToken token)
        {
            var buffer = new List<byte>(128);
            var single = new byte[1];
            while (true)
            {
                if (await stream.ReadAsync(single, token) == 0) throw new IOException("SMTP 服务器关闭了连接。");
                if (single[0] == (byte)'\n')
                {
                    if (buffer.Count > 0 && buffer[^1] == (byte)'\r') buffer.RemoveAt(buffer.Count - 1);
                    return Encoding.UTF8.GetString(buffer.ToArray());
                }
                buffer.Add(single[0]);
                if (buffer.Count > 2048) throw new IOException("SMTP 响应行过长。");
            }
        }
    }
}
using System.Security.Cryptography;
using System.Text;

namespace NASManager.Services;

/// <summary>
/// In-memory state for the self-service password recovery: one live code per account plus per-account and per-IP
/// send budgets, so the public endpoint cannot be turned into a mail pump or an unlimited guessing oracle.
/// State is process-local on purpose — a restart invalidates pending codes.
/// </summary>
public sealed class RecoveryCodes(TimeProvider clock)
{
    public const int CodeSeconds = 300;
    public const int ResendSeconds = 60;
    public const int UserSendsPerHour = 5;
    public const int IpSendsPerHour = 10;
    public const int MaxAttempts = 5;

    public enum VerifyResult { Ok, Wrong, Missing }
    private sealed class Ticket
    {
        public byte[] Hash { get; init; } = [];
        public DateTimeOffset Expires { get; init; }
        public int Attempts { get; set; }
    }
    private readonly Dictionary<string, Ticket> tickets = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<DateTimeOffset>> userSends = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<DateTimeOffset>> ipSends = new(StringComparer.Ordinal);
    private readonly object gate = new();

    /// <summary>Reserves a send slot and generates the code; call <see cref="CancelIssue"/> if the mail fails.</summary>
    public bool TryIssue(string user, string ip, out string code, out int retrySeconds)
    {
        lock (gate)
        {
            var now = clock.GetUtcNow();
            Prune(now);
            code = "";
            retrySeconds = 0;
            if (userSends.TryGetValue(user, out var sends) && sends.Count > 0)
            {
                var elapsed = (now - sends[^1]).TotalSeconds;
                if (elapsed < ResendSeconds)
                {
                    retrySeconds = (int)Math.Ceiling(ResendSeconds - elapsed);
                    return false;
                }
            }
            if (sends is { Count: >= UserSendsPerHour } || (ipSends.TryGetValue(ip, out var fromIp) && fromIp.Count >= IpSendsPerHour))
            {
                retrySeconds = 60;
                return false;
            }
            code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
            tickets[user] = new Ticket { Hash = Hash(code), Expires = now.AddSeconds(CodeSeconds), Attempts = MaxAttempts };
            (sends ??= userSends[user] = []).Add(now);
            (ipSends.TryGetValue(ip, out var ipList) ? ipList : ipSends[ip] = []).Add(now);
            return true;
        }
    }

    public void CancelIssue(string user, string ip)
    {
        lock (gate)
        {
            tickets.Remove(user);
            if (userSends.TryGetValue(user, out var sends) && sends.Count > 0) sends.RemoveAt(sends.Count - 1);
            if (ipSends.TryGetValue(ip, out var fromIp) && fromIp.Count > 0) fromIp.RemoveAt(fromIp.Count - 1);
        }
    }

    public VerifyResult Verify(string user, string code)
    {
        lock (gate)
        {
            var now = clock.GetUtcNow();
            Prune(now);
            if (!tickets.TryGetValue(user, out var ticket) || ticket.Expires <= now) return VerifyResult.Missing;
            if (CryptographicOperations.FixedTimeEquals(ticket.Hash, Hash(code)))
            {
                tickets.Remove(user);
                return VerifyResult.Ok;
            }
            if (--ticket.Attempts <= 0) tickets.Remove(user);
            return VerifyResult.Wrong;
        }
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var pair in tickets.ToArray())
            if (pair.Value.Expires <= now) tickets.Remove(pair.Key);
        var cutoff = now.AddHours(-1);
        foreach (var map in new[] { userSends, ipSends })
            foreach (var pair in map.ToArray())
            {
                pair.Value.RemoveAll(at => at < cutoff);
                if (pair.Value.Count == 0) map.Remove(pair.Key);
            }
    }

    private static byte[] Hash(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));
}
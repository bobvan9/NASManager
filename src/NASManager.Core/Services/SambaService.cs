using System.Text.Json;
using System.Text.RegularExpressions;

namespace NASManager.Services;

public sealed record SambaShare(string Name, string Path, string SourceFile, string[] ValidUsers, string[] WriteUsers, string[]? InvalidUsers = null, bool CanManage = false)
{
    public string Permission(string user, bool allowWriteListAccess = false)
    {
        bool Matches(string token) => token == user;
        if ((InvalidUsers ?? []).Any(Matches)) return "none";
        // Preserve the portal's explicit allow-list model, not guest access.
        var allowed = ValidUsers.Length == 0
            ? WriteUsers.Any(Matches)
            : ValidUsers.Any(Matches) || (allowWriteListAccess && WriteUsers.Any(Matches));
        return !allowed ? "none" : WriteUsers.Any(Matches) ? "write" : "read";
    }

    public static IReadOnlyList<SambaShare> Parse(string source, string content, bool canManage = false)
    {
        var shares = new List<SambaShare>();
        string? name = null;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        void Finish()
        {
            if (name is null || name.Equals("global", StringComparison.OrdinalIgnoreCase)) return;
            shares.Add(new(name, values.GetValueOrDefault("path", ""), source,
                Tokens(values.GetValueOrDefault("valid users", "")), Tokens(values.GetValueOrDefault("write list", "")),
                Tokens(values.GetValueOrDefault("invalid users", "")), canManage));
        }
        foreach (var raw in content.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] is '#' or ';') continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                Finish();
                name = line[1..^1].Trim();
                values.Clear();
                continue;
            }
            var equals = line.IndexOf('=');
            if (name is not null && equals > 0)
                values[Regex.Replace(line[..equals].Trim(), @"\s+", " ")] = line[(equals + 1)..].Trim();
        }
        Finish();
        return shares;
    }

    private static string[] Tokens(string text) => Regex.Split(text.Trim(), @"\s+")
        .Where(t => t.Length > 0).Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).ToArray();
}

public sealed record SambaShareAccess(SambaShare Share, string Permission)
{
    public bool CanWrite => Permission == "write";
}

public sealed class SambaService(IPrivilegedClient client, PortalSettings settings)
{
    public async Task<IReadOnlyList<SambaShare>> GetSharesAsync(CancellationToken token = default)
    {
        var data = await client.InvokeAsync("snapshot", cancellationToken: token);
        var shares = new List<SambaShare>();
        var managedFiles = data.TryGetProperty("managedFiles", out var managed)
            ? managed.Deserialize<string[]>() ?? [] : [];
        foreach (var file in data.GetProperty("files").EnumerateObject())
            shares.AddRange(SambaShare.Parse(file.Name, file.Value.GetString() ?? "", managedFiles.Contains(file.Name, StringComparer.Ordinal)));
        if (shares.GroupBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() > 1))
            throw new PortalOperationException("共享名重复，无法安全管理；请先整理 Samba 配置。");
        return shares.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public async Task<string[]> GetUsersAsync(CancellationToken token = default)
        => (await client.InvokeAsync("users", cancellationToken: token)).Deserialize<string[]>()
            ?? throw new PortalOperationException("无法读取系统用户列表。");

    public async Task<IReadOnlyList<SambaShare>> GetAllowedSharesAsync(string user, CancellationToken token = default,
        bool allowWriteListAccess = false)
        => (await GetAllowedShareAccessAsync(user, token, allowWriteListAccess)).Select(a => a.Share).ToArray();

    public async Task<IReadOnlyList<SambaShareAccess>> GetAllowedShareAccessAsync(string user, CancellationToken token = default,
        bool allowWriteListAccess = false)
    {
        var shares = await GetSharesAsync(token);
        return shares.Select(share => new SambaShareAccess(share, share.Permission(user, allowWriteListAccess)))
            .Where(access => access.Permission != "none").ToArray();
    }

    public async Task<bool> VerifyAsync(string user, string password, CancellationToken token = default)
        => (await client.InvokeAsync("verify", new { user, password }, token)).GetBoolean();

    public bool IsPrivate(SambaShare share) => settings.PrivateRoot.Length > 0
        && FileBrowser.IsInside(settings.PrivateRoot, share.Path);
}

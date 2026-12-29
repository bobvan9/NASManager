using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace NASManager.Helper;

public static class ConfigEditor
{
    public const string DenyAllUser = "__nasmanager_no_access__";
    public const string PortalShareConfigFile = "10_portal.conf";
    public static bool ValidUser(string user) => user != DenyAllUser && Regex.IsMatch(user, "^[a-z_][a-z0-9_-]{0,31}$");
    public static bool ValidShareName(string name) => !string.IsNullOrWhiteSpace(name) && Regex.IsMatch(name, "^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$");
    private static string? Section(string line)
    {
        var text = line.Trim();
        return text.StartsWith('[') && text.EndsWith(']') ? text[1..^1].Trim() : null;
    }

    public static string SetPermission(string content, string share, string user, string permission)
    {
        if (!ValidUser(user) || permission is not ("none" or "read" or "write"))
            throw new InvalidOperationException("用户名或权限无效。");
        var lines = content.Replace("\r\n", "\n").TrimEnd('\n').Split('\n').ToList();
        var start = lines.FindIndex(line => string.Equals(Section(line), share, StringComparison.OrdinalIgnoreCase));
        if (start < 0) throw new InvalidOperationException("未找到共享段：" + share);
        var end = start + 1;
        while (end < lines.Count && Section(lines[end]) is null) end++;
        var changed = false;
        foreach (var key in new[] { "valid users", "write list" })
        {
            var indexes = Enumerable.Range(start + 1, end - start - 1)
                .Where(i => Key(lines[i]).Equals(key, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (indexes.Length > 1) throw new InvalidOperationException("共享中存在重复权限指令，请先整理配置。");
            var index = indexes.Length == 0 ? -1 : indexes[0];
            List<string> tokens = index < 0 ? [] : Regex.Split(lines[index][(lines[index].IndexOf('=') + 1)..].Trim(), @"\s+")
                .Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var original = tokens.ToArray();
            tokens.RemoveAll(t => t == DenyAllUser);
            tokens.RemoveAll(t => t.Equals(user, StringComparison.OrdinalIgnoreCase));
            if (permission == "write" || (key == "valid users" && permission == "read")) tokens.Add(user);
            // An empty Samba "valid users" opens access; retain a reserved nonexistent user.
            if (key == "valid users" && original.Length > 0 && tokens.Count == 0) tokens.Add(DenyAllUser);
            if (original.SequenceEqual(tokens, StringComparer.OrdinalIgnoreCase)) continue;
            changed = true;
            var replacement = "    " + key + " = " + string.Join(' ', tokens);
            if (index >= 0) lines[index] = replacement;
            else { lines.Insert(end, replacement); end++; }
        }
        return changed ? string.Join('\n', lines) + "\n" : content;
    }

    private static string Key(string line) => line.Contains('=')
        ? Regex.Replace(line[..line.IndexOf('=')].Trim(), @"\s+", " ") : "";

    /// <summary>读取不含变量的绝对 include 路径。</summary>
    public static IEnumerable<string> IncludePaths(string content)
    {
        foreach (var raw in content.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] is '#' or ';' || !Key(line).Equals("include", StringComparison.OrdinalIgnoreCase))
                continue;
            var path = line[(line.IndexOf('=') + 1)..].Trim();
            if (!path.StartsWith('/') || path.Contains('%') || path.Any(char.IsControl))
                throw new InvalidOperationException("include 必须使用不含变量的绝对路径：" + path);
            if (path.Contains('*') || path.Contains('?'))
            {
                var dir = Path.GetDirectoryName(path)!;
                var pattern = Path.GetFileName(path);
                if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(pattern))
                    throw new InvalidOperationException("通配 include 必须指向明确的目录：" + path);
                if (!Directory.Exists(dir)) yield break;
                foreach (var file in Directory.EnumerateFiles(dir, pattern).Order(StringComparer.Ordinal))
                    yield return file;
            }
            else yield return path;
        }
    }

    /// <summary>主配置是否显式 include 了该绝对路径文件（Samba 不展开通配，因此通配命中不算）。</summary>
    public static bool IncludesFile(string content, string path) => content.Split('\n')
        .Any(line => Key(line).Equals("include", StringComparison.OrdinalIgnoreCase)
            && line[(line.IndexOf('=') + 1)..].Trim().TrimEnd('/') == path);

    public static IEnumerable<string> ShareNames(string content) => content.Split('\n').Select(Section)
        .OfType<string>().Where(s => !s.Equals("global", StringComparison.OrdinalIgnoreCase));

    public static Dictionary<string, string> SharePaths(string content)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? section = null;
        foreach (var line in content.Split('\n'))
        {
            var name = Section(line);
            if (name is not null) { section = name; continue; }
            if (section is not null && !section.Equals("global", StringComparison.OrdinalIgnoreCase)
                && Key(line).Equals("path", StringComparison.OrdinalIgnoreCase))
                result[section] = line[(line.IndexOf('=') + 1)..].Trim();
        }
        return result;
    }

    public static string RemoveSection(string content, string name)
    {
        var lines = content.Replace("\r\n", "\n").Split('\n');
        var keep = new List<string>();
        var remove = false;
        foreach (var line in lines)
        {
            var section = Section(line);
            if (section is not null) remove = section.Equals(name, StringComparison.OrdinalIgnoreCase);
            if (!remove) keep.Add(line);
        }
        return string.Join('\n', keep).TrimEnd('\n') + "\n";
    }

    public static string PrivateSection(string user, string root, string createMask = "0640", string directoryMask = "0750")
    {
        if (!ValidUser(user)) throw new InvalidOperationException("用户名无效。");
        if (!IsMode(createMask) || !IsMode(directoryMask)) throw new InvalidOperationException("共享权限模式必须是 4 位八进制。");
        return $"[{user}]\n    path = {root.TrimEnd('/')}/{user}\n    valid users = {user}\n    write list = {user}\n"
            + $"    create mask = {createMask}\n    directory mask = {directoryMask}\n";
    }

    public static string NewShareSection(string name, string path, string owner, string createMask = "0644", string directoryMask = "0755")
    {
        if (!ValidShareName(name)) throw new InvalidOperationException("共享名称无效。");
        if (!ValidUser(owner)) throw new InvalidOperationException("所有者用户无效。");
        if (!IsMode(createMask) || !IsMode(directoryMask)) throw new InvalidOperationException("共享权限模式必须是 4 位八进制。");
        if (!path.StartsWith('/') || path.Any(char.IsControl)) throw new InvalidOperationException("共享路径无效。");
        return $"[{name}]\n    path = {path}\n    valid users = {owner}\n    write list = {owner}\n"
            + $"    create mask = {createMask}\n    directory mask = {directoryMask}\n";
    }

    public static bool IsMode(string mode) => Regex.IsMatch(mode, "^0[0-7]{3}$");

    public static string UpsertSection(string content, string section)
    {
        var newLines = section.Replace("\r\n", "\n").TrimEnd('\n').Split('\n');
        var name = Section(newLines[0]) ?? throw new InvalidOperationException("共享段格式无效。");
        var lines = content.Replace("\r\n", "\n").TrimEnd('\n').Split('\n').ToList();
        if (lines.Count == 1 && lines[0].Length == 0) lines.Clear();
        var start = lines.FindIndex(line => string.Equals(Section(line), name, StringComparison.OrdinalIgnoreCase));
        if (start >= 0)
        {
            var end = start + 1;
            while (end < lines.Count && Section(lines[end]) is null) end++;
            lines.RemoveRange(start, end - start);
            lines.InsertRange(start, newLines);
        }
        else
        {
            if (lines.Count > 0 && lines[^1].Length > 0) lines.Add("");
            lines.AddRange(newLines);
        }
        return string.Join('\n', lines).TrimEnd('\n') + "\n";
    }

    public static string Fingerprint(IReadOnlyDictionary<string, string> files, string user)
    {
        var buffer = new StringBuilder(user).Append('\0');
        foreach (var file in files.OrderBy(f => f.Key, StringComparer.Ordinal))
            buffer.Append(file.Key).Append('\0').Append(file.Value).Append('\0');
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(buffer.ToString())));
    }

    public static Dictionary<string, string> RemovalChanges(IReadOnlyDictionary<string, string> files, string user, string privateFile)
    {
        var changes = new Dictionary<string, string>();
        foreach (var file in files)
        {
            var updated = file.Value;
            foreach (var share in ShareNames(file.Value))
                updated = SetPermission(updated, share, user, "none");
            if (file.Key == privateFile) updated = RemoveSection(updated, user);
            if (updated != file.Value) changes[file.Key] = updated;
        }
        return changes;
    }
}

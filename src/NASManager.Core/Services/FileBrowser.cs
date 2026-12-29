using System.IO.Compression;

namespace NASManager.Services;

public sealed record BrowserEntry(string Name, string RelativePath, bool IsDirectory, long Size, DateTime Modified)
{
    public string SizeText => IsDirectory ? "-" : DiskVolume.FormatSize(Size);

    public string TypeText => IsDirectory ? "目录"
        : Path.GetExtension(Name).TrimStart('.').ToUpperInvariant() is { Length: > 0 } extension ? extension + " 文件" : "文件";
}

public sealed class FileUploadTooLargeException : Exception
{
    public FileUploadTooLargeException() : base("文件超过上传大小限制。") { }
}

public sealed class FileBrowser(PortalSettings settings)
{
    public static bool IsInside(string root, string path)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        var fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        return fullPath.Equals(fullRoot, comparison)
            || fullPath.StartsWith(Path.EndsInDirectorySeparator(fullRoot) ? fullRoot : fullRoot + Path.DirectorySeparatorChar, comparison);
    }

    public static string Resolve(string root, string relative)
    {
        if (!Path.IsPathFullyQualified(root) || Path.IsPathRooted(relative) || relative.Contains('\\')
            || relative.Split('/').Any(p => p is ".." or ".") || relative.Any(char.IsControl))
            throw new PortalOperationException("路径无效或越界。");
        var path = Path.GetFullPath(Path.Combine(root, relative));
        if (!IsInside(root, path)) throw new PortalOperationException("路径越界。");
        // Reject symlinks, including ancestors above the share root. This also avoids ZIP cycles.
        var current = new DirectoryInfo(Path.GetPathRoot(path)!);
        foreach (var part in path[Path.GetPathRoot(path)!.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            var next = Path.Combine(current.FullName, part);
            var attributes = File.GetAttributes(next);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new PortalOperationException("出于安全考虑，文件浏览器不访问符号链接；请配置真实共享路径。");
            current = new DirectoryInfo(next);
        }
        return path;
    }

    public IReadOnlyList<BrowserEntry> List(string root, string relative)
    {
        var directory = Resolve(root, relative);
        return Directory.EnumerateFileSystemEntries(directory).Select(path =>
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0) return null;
            var isDirectory = (attributes & FileAttributes.Directory) != 0;
            var info = new FileInfo(path);
            return new BrowserEntry(info.Name, Path.GetRelativePath(root, path).Replace('\\', '/'), isDirectory,
                isDirectory ? 0 : info.Length, info.LastWriteTime);
        }).OfType<BrowserEntry>().OrderByDescending(e => e.IsDirectory).ThenBy(e => e.Name, NaturalComparer.Instance).ToArray();
    }

    public FileStream OpenDownload(string root, string relative)
    {
        var stream = SecureFiles.OpenRead(root, relative);
        try
        {
            if (!stream.CanSeek) throw new PortalOperationException("不支持下载设备或特殊文件。");
            if (stream.Length > settings.MaxDownloadBytes)
                throw new PortalOperationException($"文件超过下载限制（{settings.MaxDownloadBytes} 字节）。");
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    public async Task WriteFileAsync(string root, string relative, Stream content, CancellationToken token = default)
    {
        if (string.IsNullOrEmpty(relative) || relative.EndsWith('/') || Path.IsPathRooted(relative)
            || relative.Contains('\\') || relative.Any(char.IsControl)
            || relative.Split('/').Any(p => p.Length == 0 || p is "." or ".."))
            throw new PortalOperationException("上传路径无效。");
        await SecureFiles.WriteAtomicAsync(root, relative, content, settings.MaxUploadBytes, token);
    }

    public async Task<FileStream> CreateArchiveAsync(string root, string[] selected, CancellationToken token = default)
    {
        if (selected.Length is 0 || selected.Length > settings.MaxArchiveEntries || selected.Any(string.IsNullOrWhiteSpace))
            throw new PortalOperationException("请选择有效的文件或目录，且不要超过条目数量限制。");
        var discovered = new HashSet<string>(selected, StringComparer.Ordinal);
        var pending = new Queue<string>(discovered);
        var paths = new List<(string Path, string Relative, bool Directory)>();
        long bytes = 0;
        while (pending.TryDequeue(out var relative))
        {
            token.ThrowIfCancellationRequested();
            var path = Resolve(root, relative);
            var directory = Directory.Exists(path);
            paths.Add((path, relative, directory));
            if (directory)
                foreach (var child in Directory.EnumerateFileSystemEntries(path))
                {
                    var next = Path.GetRelativePath(root, child).Replace('\\', '/');
                    if (!discovered.Add(next)) continue;
                    if (discovered.Count > settings.MaxArchiveEntries) throw new PortalOperationException("压缩包条目数量超过限制。");
                    pending.Enqueue(next);
                }
            else
            {
                bytes = checked(bytes + new FileInfo(path).Length);
                if (bytes > settings.MaxDownloadBytes) throw new PortalOperationException("所选文件总大小超过下载限制，请减少选择。");
            }
        }
        var temp = Path.Combine(Path.GetTempPath(), $"nasmanager-{Guid.NewGuid():N}.zip");
        var output = new FileStream(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536,
            FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        try
        {
            using (var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
            {
                long copied = 0;
                var buffer = new byte[65536];
                foreach (var item in paths)
                {
                    var entry = zip.CreateEntry(item.Relative + (item.Directory ? "/" : ""), CompressionLevel.Fastest);
                    if (item.Directory) continue;
                    await using var input = SecureFiles.OpenRead(root, item.Relative);
                    if (!input.CanSeek) throw new PortalOperationException("不支持打包设备或特殊文件。");
                    await using var destination = entry.Open();
                    int count;
                    while ((count = await input.ReadAsync(buffer, token)) != 0)
                    {
                        copied = checked(copied + count);
                        if (copied > settings.MaxDownloadBytes)
                            throw new PortalOperationException("文件在打包过程中增大并超过下载限制。");
                        await destination.WriteAsync(buffer.AsMemory(0, count), token);
                    }
                }
            }
            output.Position = 0;
            return output;
        }
        catch
        {
            await output.DisposeAsync();
            throw;
        }
    }
}

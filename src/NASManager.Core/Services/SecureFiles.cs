using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace NASManager.Services;

internal static class SecureFiles
{
    public static FileStream OpenRead(string root, string relative)
    {
        var path = FileBrowser.Resolve(root, relative);
        if (!OperatingSystem.IsLinux())
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous);
        // O_PATH opens need only search (x) on the directory, unlike O_RDONLY which needs read (r);
        // x-only roots (e.g. mode 2711) must still traverse like a plain path lookup would.
        const int directoryFlags = 0x200000 | 0x10000 | 0x20000 | 0x80000;
        var fd = Open("/", directoryFlags);
        if (fd < 0) throw Failure();
        var handle = new SafeFileHandle(fd, ownsHandle: true);
        try
        {
            var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            for (var i = 0; i < parts.Length; i++)
            {
                // Walk pinned directory descriptors with O_NOFOLLOW, not a check-then-open pathname.
                var flags = i == parts.Length - 1 ? 0x20000 | 0x80000 | 0x800 : directoryFlags;
                fd = OpenAt(handle, parts[i], flags);
                if (fd < 0) throw Failure();
                var next = new SafeFileHandle(fd, ownsHandle: true);
                handle.Dispose();
                handle = next;
            }
            return new FileStream(handle, FileAccess.Read, 65536, isAsync: false);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public static Task WriteAtomicAsync(string root, string relative, Stream content, long maxBytes,
        CancellationToken token = default)
        => OperatingSystem.IsLinux()
            ? WriteLinuxAsync(root, relative, content, maxBytes, token)
            : WriteWindowsAsync(root, relative, content, maxBytes, token);

    private static async Task WriteWindowsAsync(string root, string relative, Stream content, long maxBytes,
        CancellationToken token)
    {
        var rootPath = FileBrowser.Resolve(root, "");
        var segments = relative.Split('/');
        if (segments.Any(s => s.Contains(':') || s.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0))
            throw new PortalOperationException("上传路径无效。");
        var current = rootPath;
        for (var i = 0; i < segments.Length - 1; i++)
        {
            var next = Path.Combine(current, segments[i]);
            if (!Directory.Exists(next))
            {
                if (File.Exists(next)) throw new IOException("上传路径中的某一级不是文件夹。");
                Directory.CreateDirectory(next);
            }
            var attributes = File.GetAttributes(next);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new PortalOperationException("出于安全考虑，文件浏览器不访问符号链接；请配置真实共享路径。");
            if ((attributes & FileAttributes.Directory) == 0)
                throw new IOException("上传路径中的某一级不是文件夹。");
            current = next;
        }
        var target = Path.Combine(current, segments[^1]);
        FileAttributes targetAttributes;
        try { targetAttributes = File.GetAttributes(target); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { targetAttributes = 0; }
        if ((targetAttributes & FileAttributes.ReparsePoint) != 0)
            throw new PortalOperationException("出于安全考虑，文件浏览器不访问符号链接；请配置真实共享路径。");
        if ((targetAttributes & FileAttributes.Directory) != 0)
            throw new IOException("目标路径是文件夹，无法覆盖上传。");
        var tempPath = Path.Combine(current, $".nasmanager-upload-{Guid.NewGuid():N}.tmp");
        var temp = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous);
        try
        {
            var copied = await CopyLimitedAsync(content, temp, maxBytes, token);
            if (copied == 0) throw new PortalOperationException("不能上传空文件。");
            await temp.FlushAsync(token);
            await temp.DisposeAsync();
            File.Move(tempPath, target, overwrite: true);
        }
        catch
        {
            temp.Dispose();
            try { File.Delete(tempPath); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            throw;
        }
    }

    private static async Task WriteLinuxAsync(string root, string relative, Stream content, long maxBytes,
        CancellationToken token)
    {
        // O_PATH opens need only search (x) on the directory, unlike O_RDONLY which needs read (r);
        // x-only roots (e.g. mode 2711) must still traverse like a plain path lookup would.
        const int directoryFlags = 0x200000 | 0x10000 | 0x20000 | 0x80000;
        const int createFlags = 0x1 | 0x40 | 0x80 | 0x20000 | 0x80000;
        const uint createMode = 0x1B6;
        const int noEntry = 2;
        const int alreadyExists = 17;
        var rootPath = FileBrowser.Resolve(root, "");
        if (!rootPath.StartsWith('/')) throw new PortalOperationException("路径无效。");
        var rootParts = rootPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var segments = relative.Split('/');
        var fd = Open("/", directoryFlags);
        if (fd < 0) throw Failure();
        var handle = new SafeFileHandle(fd, ownsHandle: true);
        try
        {
            foreach (var part in rootParts)
            {
                var nextFd = OpenAt(handle, part, directoryFlags);
                if (nextFd < 0) throw Failure();
                var next = new SafeFileHandle(nextFd, ownsHandle: true);
                handle.Dispose();
                handle = next;
            }
            for (var i = 0; i < segments.Length - 1; i++)
            {
                var nextFd = OpenAt(handle, segments[i], directoryFlags);
                if (nextFd < 0)
                {
                    if (Marshal.GetLastPInvokeError() != noEntry) throw Failure();
                    if (MkdirAt(handle, segments[i], 0x1FF) != 0 && Marshal.GetLastPInvokeError() != alreadyExists)
                        throw Failure();
                    nextFd = OpenAt(handle, segments[i], directoryFlags);
                    if (nextFd < 0) throw Failure();
                }
                var next = new SafeFileHandle(nextFd, ownsHandle: true);
                handle.Dispose();
                handle = next;
            }
            var tempName = $".nasmanager-upload-{Guid.NewGuid():N}.tmp";
            var fileFd = OpenAtCreate(handle, tempName, createFlags, createMode);
            if (fileFd < 0) throw Failure();
            var fileHandle = new SafeFileHandle(fileFd, ownsHandle: true);
            var fileStream = new FileStream(fileHandle, FileAccess.Write, 65536, isAsync: false);
            var renamed = false;
            try
            {
                var copied = await CopyLimitedAsync(content, fileStream, maxBytes, token);
                if (copied == 0) throw new PortalOperationException("不能上传空文件。");
                fileStream.Flush();
                fileStream.Dispose();
                if (RenameAt(handle, tempName, handle, segments[^1]) != 0) throw Failure();
                renamed = true;
            }
            catch
            {
                fileStream.Dispose();
                if (!renamed) _ = UnlinkAt(handle, tempName, 0);
                throw;
            }
        }
        finally
        {
            handle.Dispose();
        }
    }

    private static async Task<long> CopyLimitedAsync(Stream source, Stream destination, long maxBytes,
        CancellationToken token)
    {
        if (maxBytes <= 0) throw new FileUploadTooLargeException();
        var buffer = new byte[65536];
        long total = 0;
        while (true)
        {
            var count = await source.ReadAsync(buffer.AsMemory(), token);
            if (count == 0) break;
            if (count > maxBytes - total) throw new FileUploadTooLargeException();
            total += count;
            await destination.WriteAsync(buffer.AsMemory(0, count), token);
        }
        return total;
    }

    private static IOException Failure() => new("无法安全打开文件；路径、权限或符号链接可能已变化。",
        new Win32Exception(Marshal.GetLastPInvokeError()));

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "openat", SetLastError = true)]
    private static extern int OpenAt(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, int flags);

    [DllImport("libc", EntryPoint = "openat", SetLastError = true)]
    private static extern int OpenAtCreate(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string name,
        int flags, uint mode);

    [DllImport("libc", EntryPoint = "mkdirat", SetLastError = true)]
    private static extern int MkdirAt(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, uint mode);

    [DllImport("libc", EntryPoint = "renameat", SetLastError = true)]
    private static extern int RenameAt(SafeFileHandle oldDirectory, [MarshalAs(UnmanagedType.LPUTF8Str)] string oldName,
        SafeFileHandle newDirectory, [MarshalAs(UnmanagedType.LPUTF8Str)] string newName);

    [DllImport("libc", EntryPoint = "unlinkat", SetLastError = true)]
    private static extern int UnlinkAt(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, int flags);
}

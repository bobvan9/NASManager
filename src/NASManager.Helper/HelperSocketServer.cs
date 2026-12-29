using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace NASManager.Helper;

/// <summary>
/// Serves one JSON request per connection, which keeps the "one invocation per request" contract the
/// sudo transport had. Requests are handled one at a time so two writes can never overlap the same files.
/// </summary>
public sealed class HelperSocketServer : IDisposable
{
    private const int MaxRequestBytes = 1024 * 1024;
    private readonly Socket listener;
    private readonly Func<string, JsonElement, Task<object>> execute;

    public HelperSocketServer(string path, Func<string, JsonElement, Task<object>> execute)
    {
        File.Delete(path);
        listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(5);
        this.execute = execute;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            var socket = await listener.AcceptAsync(cancellationToken);
            using (socket)
            {
                await HandleAsync(socket, cancellationToken);
            }
        }
    }

    private async Task HandleAsync(Socket socket, CancellationToken shutdown)
    {
        string action = "";
        try
        {
            using var readTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            Func<Memory<byte>, CancellationToken, ValueTask<int>> receive = socket.ReceiveAsync;
            string request;
            try
            {
                request = await ReadLimitedAsync(receive, readTimeout.Token);
            }
            finally
            {
                await DrainAsync(receive, readTimeout.Token);
            }
            using var document = JsonDocument.Parse(request);
            action = document.RootElement.GetProperty("action").GetString() ?? "";
            var data = await execute(action, document.RootElement.GetProperty("payload"));
            await WriteAsync(socket, new { ok = true, data }, shutdown);
            Console.Error.WriteLine($"Completed action={action}");
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException
            or JsonException or System.ComponentModel.Win32Exception or KeyNotFoundException
            or OperationCanceledException or SocketException)
        {
            Console.Error.WriteLine($"Rejected operation: {ex.Message}");
            try
            {
                await WriteAsync(socket, new { ok = false, error = ex.Message }, CancellationToken.None);
            }
            catch (Exception ignored) when (ignored is IOException or SocketException)
            {
            }
        }
    }

    public static Task<string> ReadRequestAsync(Stream input, CancellationToken cancellationToken)
        => ReadLimitedAsync(input.ReadAsync, cancellationToken);

    private static async Task<string> ReadLimitedAsync(Func<Memory<byte>, CancellationToken, ValueTask<int>> read,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[MaxRequestBytes + 1];
        var length = 0;
        while (length < buffer.Length)
        {
            var count = await read(buffer.AsMemory(length), cancellationToken);
            if (count == 0) break;
            length += count;
        }
        if (length == 0 || length > MaxRequestBytes) throw new InvalidOperationException("Invalid request size.");
        return Encoding.UTF8.GetString(buffer, 0, length);
    }

    private static async Task DrainAsync(Func<Memory<byte>, CancellationToken, ValueTask<int>> read,
        CancellationToken cancellationToken)
    {
        // The socket lingers on close while bytes stay unread, which would stall the one-at-a-time queue.
        var scratch = new byte[4096];
        try
        {
            while (await read(scratch, cancellationToken) != 0)
            {
            }
        }
        catch (Exception ignored) when (ignored is IOException or SocketException or OperationCanceledException)
        {
        }
    }

    private static async Task WriteAsync(Socket socket, object response, CancellationToken cancellationToken)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(response) + "\n");
        await socket.SendAsync(bytes, SocketFlags.None, cancellationToken);
    }

    public void Dispose() => listener.Dispose();
}

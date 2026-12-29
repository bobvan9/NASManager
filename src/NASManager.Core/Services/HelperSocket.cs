using System.Net.Sockets;
using System.Text;

namespace NASManager.Services;

/// <summary>
/// Wire client for a helper that runs outside this process. One connection carries exactly one
/// request/response pair, which is what the sudo-per-call transport already guarantees.
/// </summary>
public static class HelperSocket
{
    public static async Task<string> RequestAsync(string path, string request, CancellationToken cancellationToken)
    {
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken);
        await socket.SendAsync(Encoding.UTF8.GetBytes(request), SocketFlags.None, cancellationToken);
        socket.Shutdown(SocketShutdown.Send);
        var buffer = new byte[81920];
        using var response = new MemoryStream();
        int read;
        while ((read = await socket.ReceiveAsync(buffer, cancellationToken)) != 0)
        {
            response.Write(buffer.AsSpan(0, read));
        }
        return Encoding.UTF8.GetString(response.ToArray());
    }
}

using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace NASManager.Services;

// Administrator-maintained user -> email registry for the self-service password recovery. The helper writes the
// file as root and the site only reads it; every call re-reads so a save shows up without a restart.
public sealed class EmailBook(PortalSettings settings, ILogger<EmailBook> logger)
{
    public string FilePath => settings.EmailFile;

    public IReadOnlyDictionary<string, string> ReadAll()
    {
        try
        {
            if (!File.Exists(FilePath)) return new Dictionary<string, string>();
            var map = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(FilePath))
                ?? new Dictionary<string, string>();
            // A hand-edited file must not put arbitrary values in front of the administrator; the helper
            // rejects these shapes on save, so filtering here only guards manual edits.
            return map.Where(p => PortalSettings.ValidUser(p.Key) && PortalSettings.ValidEmail(p.Value))
                .ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            logger.LogWarning(ex, "Unable to read email registry {Path}", FilePath);
            return new Dictionary<string, string>();
        }
    }
}
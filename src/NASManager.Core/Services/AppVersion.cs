using System.Reflection;

namespace NASManager.Services;

public static class AppVersion
{
    // Set by Directory.Build.props, e.g. "1.0.1"; shown as "版本 1.0.1" in the page footer.
    public static string Current { get; } = typeof(AppVersion).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        is { Length: > 0 } version ? version : "unknown";
}

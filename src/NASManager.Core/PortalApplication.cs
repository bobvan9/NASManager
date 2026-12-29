using NASManager.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace NASManager;

public static class PortalApplication
{
    public static WebApplication Create(WebApplicationBuilder builder)
    {
        var configFile = Environment.GetEnvironmentVariable("NASMANAGER_CONFIG");
        if (!string.IsNullOrEmpty(configFile))
            builder.Configuration.AddJsonFile(configFile, optional: false, reloadOnChange: false);
        builder.Configuration.AddEnvironmentVariables();
        // The admin-editable file is one more configuration layer on top of Portal. Its path must be known
        // before it can be added, hence the first bind; the environment is added again afterwards so a
        // deployment-level override still outranks the file.
        var boot = builder.Configuration.GetSection("Portal").Get<PortalSettings>() ?? new();
        boot.Validate();
        AddSettingsFileLayer(builder.Configuration, boot.SettingsFile);
        builder.Configuration.AddEnvironmentVariables();
        var settings = builder.Configuration.GetSection("Portal").Get<PortalSettings>() ?? new();
        // The settings file keeps roots as one newline-separated string so the page can shorten the list;
        // expand it before validation so every consumer sees the same effective array.
        settings.ApplyShareRootsText();
        settings.Validate();
        if (!builder.Environment.IsDevelopment() && settings.AdminUsers.Length == 0)
            throw new InvalidOperationException("生产配置必须指定至少一个已存在的管理员账户。");
        // Read once here so every page resolves the same instance the config was validated against.
        builder.Services.AddSingleton(settings);
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.TryAddSingleton<IPrivilegedClient, PrivilegedClient>();
        builder.Services.AddSingleton<SambaService>();
        builder.Services.AddSingleton<FileBrowser>();
        builder.Services.AddSingleton<DiskService>();
        builder.Services.AddSingleton<HostInfoService>();
        builder.Services.AddSingleton<SettingsStore>();
        builder.Services.AddSingleton<EmailBook>();
        builder.Services.AddHttpClient();
        builder.Services.AddSingleton<RecoveryCodes>();
        builder.Services.TryAddSingleton<IEmailSender, SmtpEmailSender>();
        builder.Services.AddSingleton<IAuthorizationHandler, AdminAuthorizationHandler>();
        if (!builder.Environment.IsDevelopment())
            builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(settings.DataProtectionPath))
                .SetApplicationName(builder.Environment.ApplicationName);
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
        {
            options.LoginPath = "/";
            options.AccessDeniedPath = "/Denied";
            options.ExpireTimeSpan = TimeSpan.FromHours(24);
            options.SlidingExpiration = true;
            options.Events.OnValidatePrincipal = context =>
            {
                context.ShouldRenew = true;
                return Task.CompletedTask;
            };
            options.Cookie.Name = builder.Environment.ApplicationName + ".Auth";
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        });
        builder.Services.AddAuthorization(options =>
        {
            options.AddPolicy("Administrator", policy => policy.RequireAuthenticatedUser().AddRequirements(new AdminRequirement()));
        });
        // Lets the password page POST JSON with the same token the rendered form carries in its header.
        builder.Services.Configure<Microsoft.AspNetCore.Antiforgery.AntiforgeryOptions>(options =>
            options.HeaderName = "RequestVerificationToken");
        builder.Services.AddRazorPages(options =>
        {
            options.Conventions.AuthorizeFolder("/");
            options.Conventions.AllowAnonymousToPage("/Index");
            options.Conventions.AllowAnonymousToPage("/Recover");
            options.Conventions.AllowAnonymousToPage("/Error");
            options.Conventions.AuthorizeFolder("/Admin", "Administrator");
            options.Conventions.AuthorizePage("/Logs", "Administrator");
        }).AddMvcOptions(options => options.SuppressImplicitRequiredAttributeForNonNullableReferenceTypes = true);
        builder.Services.Configure<Microsoft.AspNetCore.Http.Features.FormOptions>(options =>
            options.MultipartBodyLengthLimit = settings.MaxUploadBytes + 1024 * 1024);
        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            // Only loopback proxies are trusted by the framework defaults.
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
        });
        var app = builder.Build();
        app.UseForwardedHeaders();
        app.UseExceptionHandler("/Error");
        // HTTPS termination is handled by reverse proxy; redirect would loop on plain HTTP.
        app.Use(async (context, next) =>
        {
            context.Response.Headers.XContentTypeOptions = "nosniff";
            context.Response.Headers["Content-Security-Policy"] =
                "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'";
            if (!context.Request.Path.StartsWithSegments("/css") && !context.Request.Path.StartsWithSegments("/js"))
                context.Response.Headers.CacheControl = "no-store";
            await next();
        });
        app.UseStaticFiles();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapRazorPages();
        return app;
    }

    // A file provider needs an existing directory, so it is rooted on the nearest ancestor that is already there.
    // That keeps the layer able to see a settings file the helper creates later, without restarting the site.
    private static void AddSettingsFileLayer(IConfigurationBuilder configuration, string path)
    {
        var full = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(full);
        var missing = new List<string>();
        while (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
        {
            missing.Add(Path.GetFileName(directory));
            directory = Path.GetDirectoryName(directory);
        }
        if (string.IsNullOrEmpty(directory)) return;
        missing.Reverse();
        var relative = string.Join(Path.DirectorySeparatorChar, missing.Append(Path.GetFileName(full)));
        try
        {
            configuration.AddJsonFile(new PhysicalFileProvider(directory), relative, optional: true, reloadOnChange: false);
        }
        catch (Exception ex) when (ex is FormatException or InvalidDataException)
        {
            // A hand-edited file can keep the site from starting, so say which one instead of a bare JSON error.
            throw new InvalidOperationException($"设置文件 {full} 不是有效的 JSON，请修正或暂时删除该文件后再启动。", ex);
        }
    }
}

using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using NASManager;
using NASManager.Helper;
using NASManager.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

var passed = 0;
async Task Check(string name, Func<Task> test)
{
    await test();
    Console.WriteLine("PASS " + name);
    passed++;
}
void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
void Reject(Action action)
{
    try { action(); }
    catch (Exception ex) when (ex is PortalOperationException or InvalidOperationException or FileNotFoundException) { return; }
    throw new InvalidOperationException("Expected rejection.");
}
var root = Path.Combine(Path.GetTempPath(), "nasmanager-tests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    await Check("Samba parser, global exclusion and authorization", () =>
    {
        var shares = SambaShare.Parse("public.conf", "[global]\nworkgroup = WORKGROUP\n[public]\npath = /srv/public\nvalid users = alice\nwrite list = alice\n");
        Assert(shares.Count == 1 && shares[0].SourceFile == "public.conf", "Parser shape.");
        Assert(shares[0].Permission("alice") == "write", "Direct write.");
        Assert(shares[0].Permission("mallory") == "none", "Access denied.");
        Assert(SambaShare.Parse("x.conf", "[x]\nvalid users = alice\nwrite list = bob\n")[0].Permission("bob") == "none", "Valid-users restriction.");
        Assert(SambaShare.Parse("x.conf", "[x]\nvalid users = alice bob\nwrite list = alice\ninvalid users = bob\n")[0]
            .Permission("bob") == "none", "Invalid-users deny takes precedence.");
        Assert(SambaShare.Parse("x.conf", "[x]\nvalid users = alice @team\nwrite list = @team\n")[0]
            .Permission("bob") == "none", "Group tokens are no longer resolved.");
        return Task.CompletedTask;
    });
    await Check("Samba include parsing and read-only sources", () =>
    {
        const string main = "[global]\npath=/ignored\n# include = /ignored.conf\n  INCLUDE = /etc/samba/conf.d/public.conf\n[mainshare]\npath=/srv/main\nvalid users=alice\n";
        Assert(ConfigEditor.IncludePaths(main).SequenceEqual(["/etc/samba/conf.d/public.conf"]), "Explicit include parsed.");
        Assert(!ConfigEditor.SharePaths(main).ContainsKey("global"), "Global path is not a share.");
        Assert(SambaShare.Parse("/etc/samba/smb.conf", main)[0].Name == "mainshare", "Main file share is visible.");
        Assert(!SambaShare.Parse("/etc/samba/smb.conf", main)[0].CanManage, "Main file defaults to read-only.");
        Assert(SambaShare.Parse("/etc/samba/conf.d/public.conf", "[public]\npath=/srv/public\n", true)[0].CanManage, "Managed source is writable.");
        Reject(() => ConfigEditor.IncludePaths("include = relative.conf").ToArray());
        Reject(() => ConfigEditor.IncludePaths("include = /etc/samba/%U.conf").ToArray());
        return Task.CompletedTask;
    });
    await Check("Permission updates preserve unrelated settings and sections", () =>
    {
        const string config = "# comment\n[public]\npath = /srv/public\nvalid users = alice bob carol\nwrite list = bob\nvfs objects = recycle\n[other]\npath = /srv/other\n";
        var read = ConfigEditor.SetPermission(config, "public", "bob", "read");
        Assert(read.Contains("valid users = alice carol bob") && read.Contains("write list = \n"), "Read update.");
        Assert(read.Contains("vfs objects = recycle") && read.Contains("[other]\npath = /srv/other"), "Unrelated config.");
        var write = ConfigEditor.SetPermission(read, "public", "bob", "write");
        Assert(write.Contains("write list = bob"), "Write update.");
        Assert(ConfigEditor.SetPermission(config, "other", "absent", "none") == config, "No-op preservation.");
        Reject(() => ConfigEditor.SetPermission(config, "missing", "bob", "read"));
        Reject(() => ConfigEditor.SetPermission(config, "public", "bob", "invalid"));
        Reject(() => ConfigEditor.SetPermission("[x]\nvalid users=a\nvalid users=b\n", "x", "bob", "read"));
        var closed = ConfigEditor.SetPermission("[x]\nvalid users=alice\nwrite list=alice\n", "x", "alice", "none");
        Assert(closed.Contains("valid users = " + ConfigEditor.DenyAllUser), "Removing final user must not open Samba access.");
        Assert(!ConfigEditor.SetPermission(closed, "x", "bob", "read").Contains(ConfigEditor.DenyAllUser), "Real grant replaces deny sentinel.");
        Assert(!ConfigEditor.ValidUser(ConfigEditor.DenyAllUser), "Deny sentinel cannot become a managed user.");
        Assert(ConfigEditor.SharePaths(config)["public"] == "/srv/public", "Effective share path parser.");
        return Task.CompletedTask;
    });
        await Check("Share creation helpers and naming", () =>
    {
        var section = ConfigEditor.NewShareSection("SS", "/srv/public/SS", "bob", "0644", "0755");
        Assert(section.Contains("[SS]") && section.Contains("path = /srv/public/SS"), "Section shape.");
        Assert(section.Contains("valid users = bob") && section.Contains("write list = bob"), "Owner preset permissions.");
        Assert(section.Contains("create mask = 0644") && section.Contains("directory mask = 0755"), "Preset masks.");
        Assert(ConfigEditor.ValidShareName("SS") && ConfigEditor.ValidShareName("share_1"), "Valid names.");
        Assert(!ConfigEditor.ValidShareName("ss/share") && !ConfigEditor.ValidShareName("1share"), "Invalid names.");
        Reject(() => ConfigEditor.NewShareSection("SS", "relative/SS", "bob", "0644", "0755"));
        Reject(() => ConfigEditor.NewShareSection("SS", "/srv/public/SS", "bad name", "0644", "0755"));
        Assert(Path.GetFileName(ConfigEditor.PortalShareConfigFile) == ConfigEditor.PortalShareConfigFile
            && ConfigEditor.PortalShareConfigFile.EndsWith(".conf", StringComparison.Ordinal), "Portal share file is a bare .conf name.");
        var portal = ConfigEditor.UpsertSection("", section);
        Assert(portal == section, "First share section lands in an empty portal file.");
        portal = ConfigEditor.UpsertSection(portal, ConfigEditor.NewShareSection("Tt", "/srv/public/Tt", "bob"));
        Assert(ConfigEditor.ShareNames(portal).SequenceEqual(["SS", "Tt"], StringComparer.OrdinalIgnoreCase), "Portal file holds one section per share.");
        portal = ConfigEditor.UpsertSection(portal, "[SS]\n    path = /srv/other/SS\n");
        Assert(ConfigEditor.SharePaths(portal)["SS"] == "/srv/other/SS" && ConfigEditor.SharePaths(portal).Count == 2, "Recreating a share replaces its section in place.");
        var deleted = ConfigEditor.RemoveSection(portal, "Tt");
        Assert(deleted.Contains("[SS]") && !deleted.Contains("[Tt]"), "Deleting one share keeps the sibling section.");
        Assert(ConfigEditor.IncludesFile("[global]\n    include = /etc/samba/conf.d/10_portal.conf\n", "/etc/samba/conf.d/10_portal.conf"), "Explicit include loads the portal file.");
        Assert(ConfigEditor.IncludesFile("[global]\nINCLUDE = /etc/samba/conf.d/10_portal.conf \n", "/etc/samba/conf.d/10_portal.conf"), "Include key is case insensitive.");
        Assert(!ConfigEditor.IncludesFile("[global]\n    include = /etc/samba/conf.d/*.conf\n", "/etc/samba/conf.d/10_portal.conf"), "Glob include is not explicit.");
        Assert(!ConfigEditor.IncludesFile("[global]\n    # include = /etc/samba/conf.d/10_portal.conf\n", "/etc/samba/conf.d/10_portal.conf"), "Commented include does not load the file.");
        Reject(() => ConfigEditor.UpsertSection("", "path = /srv/x\n"));
        return Task.CompletedTask;
    });
    await Check("Disk capacity lists every mounted disk and rejects unusable paths", async () =>
    {
        var helper = new SnapshotHelper($"[ok]\npath = {root}\nvalid users = bob\n[odd]\npath = relative/dir\n[blank]\nvalid users = bob\n");
        var report = await new DiskService(new SambaService(helper, new PortalSettings())).GetReportAsync();
        var volume = report.Volumes.Single(v => v.ShareNames.SequenceEqual(new[] { "ok" }));
        Assert(volume.TotalBytes > 0 && volume.UsedPercent is >= 0 and <= 100
            && volume.UsedBytes + volume.FreeBytes == volume.TotalBytes
            && report.Volumes.Select(v => v.Device).Distinct().Count() == report.Volumes.Count,
            "One row per filesystem with df-consistent numbers.");
        Assert(report.Volumes.Any(v => v.ShareNames.Length == 0) || DriveInfo.GetDrives().Length == 1,
            "Disks that hold no share are listed too.");
        Assert(report.Failures.Select(f => f.Share).SequenceEqual(new[] { "blank", "odd" })
            && report.Failures.All(f => f.Reason.Contains("绝对路径")), "Relative and empty share paths are reported instead of guessed.");
        Assert(DiskVolume.FormatSize(512) == "512 B" && DiskVolume.FormatSize(2L * 1024 * 1024 * 1024) == "2 GiB"
            && DiskVolume.FormatSize(4096L * 1024 * 1024 * 1024) == "4 TiB", "Capacity text uses binary units.");
        var mounts = DiskService.ParseMounts(string.Join('\n',
            "18 4 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
            "22 18 8:32 / /mnt/share35 rw,relatime shared:1 - ext4 /dev/sdb1 rw",
            "23 18 8:32 /mnt/share35/data /mnt/backup rw shared:1 - ext4 /dev/sdb1 rw",
            "24 18 8:48 / /mnt/with\\040two rw shared:1 - ext4 /dev/sdc1 rw",
            "27 18 0:43 / /tmp rw shared:1 - tmpfs tmpfs rw",
            "31 18 0:52 /srv/nfs /mnt/nas rw shared:1 - nfs 10.0.0.1:/srv rw",
            "35 18 0:60 / /mnt/cloud rw shared:1 - fuse.sshfs sshfs:/ rw",
            "39 18 7:0 / /snap/x ro shared:1 - squashfs /dev/loop0 ro",
            "42 18 252:0 / /mnt/z ro shared:1 - ext4 /dev/zram0 ro"));
        Assert(mounts.Count == 4 && mounts.All(m => m.Device.StartsWith("/dev/", StringComparison.Ordinal)),
            "Only block-device filesystems are read, so an unreachable NFS or FUSE mount cannot hang the page.");
        Assert(mounts.Single(m => m.MountPoint == "/mnt/with two").FileSystem == "ext4", "Octal-escaped mount points are decoded.");
        var groups = DiskService.GroupDevices(mounts);
        Assert(groups.Count == 3 && groups["8:32"].Mounts.Count == 2, "Bind mounts of one filesystem stay a single row.");
        var hostsBind = Path.Combine(root, "hosts");
        await File.WriteAllTextAsync(hostsBind, "127.0.0.1 localhost\n");
        var kept = DiskService.KeepDirectories([.. mounts, new DiskMount("8:17", "/dev/sda2", hostsBind, "ext4"),
            new DiskMount("9:1", "/dev/sdd1", root, "ext4")]);
        Assert(kept.Count == mounts.Count + 1 && kept.All(m => m.MountPoint != hostsBind),
            "A single-file bind mount is not a disk, and a mount point that cannot be stat'ed is still listed.");
    });
    await Check("Host info parses procfs and hides what the machine does not expose", () =>
    {
        const string x86 = "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i3-4160 CPU @ 3.60GHz\nvendor_id\t: GenuineIntel\ncpu MHz\t: 3592.018\nprocessor\t: 1\nmodel name\t: Intel(R) Core(TM) i3-4160 CPU @ 3.60GHz\n";
        Assert(HostInfoService.ParseCpuModel(x86) == "Intel(R) Core(TM) i3-4160 CPU @ 3.60GHz" && HostInfoService.CountCpuCores(x86) == 2,
            "x86 model and logical core count come from cpuinfo.");
        Assert(HostInfoService.ParseCpuModel("processor\t: 0\nModel\t: Raspberry Pi 4 Model B Rev 1.4\n") == "Raspberry Pi 4 Model B Rev 1.4",
            "ARM boards fall back to the Model line.");
        Assert(HostInfoService.ParseCpuModel("") == "" && HostInfoService.CountCpuCores("") == 0, "An unreadable cpuinfo makes no claim.");
        Assert(HostInfoService.ParseLoadAverage("0.17 0.14 0.07 1/288 215314").SequenceEqual(new[] { 0.17, 0.14, 0.07 }), "Load average parsed.");
        Assert(HostInfoService.ParseLoadAverage("x y z").Length == 0, "Malformed load average is dropped instead of guessed.");
        var mem = HostInfoService.ParseMemInfo("MemTotal:       12254780 kB\nMemAvailable:   10727424 kB\nSwapTotal:       1763324 kB\nHugePages_Total:       0\n");
        Assert(mem["MemTotal"] == 12254780L * 1024 && mem["MemAvailable"] == 10727424L * 1024 && mem.GetValueOrDefault("SwapFree") == 0,
            "Memory lines convert from kilobytes and an absent key reads as zero.");
        Assert(mem["HugePages_Total"] == 0, "A unitless line is still counted.");
        Assert(HostInfoService.ParseUptimeSeconds("1103875.20 3280091.55") == 1103875 && HostInfoService.ParseUptimeSeconds("") is null,
            "Uptime reads the first field only.");
        Assert(HostInfoService.ParseOsRelease("NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n") == "Debian GNU/Linux 13 (trixie)",
            "PRETTY_NAME wins for the system row.");
        Assert(HostInfoService.ParseOsRelease("NAME=Arch\nVERSION=rolling\n") == "Arch rolling", "Unquoted fields concatenate.");
        Assert(HostInfoService.ParseKernel("Linux version 6.12.113+deb13-amd64 (gcc) #1 SMP") == "6.12.113+deb13-amd64", "Kernel release from /proc/version.");
        Assert(HostInfoService.ParseMilliDegrees("45000") == 45 && HostInfoService.ParseMilliDegrees("-12500") == -12.5
            && HostInfoService.ParseMilliDegrees("99999999") is null && HostInfoService.ParseMilliDegrees("hot") is null,
            "Sensor millidegrees convert and implausible values are rejected.");
        Assert(HostInfo.FormatUptime(45) == "45 秒" && HostInfo.FormatUptime(90061) == "1 天 1 小时"
            && HostInfo.FormatUptime(3725) == "1 小时 2 分钟", "Uptime text stays on a human scale.");

        var bare = new HostInfo("", "", "", "", "", "", 0, null, null, null, null, null, null, null, null,
            new DateTimeOffset(2026, 11, 25, 8, 30, 0, TimeSpan.FromHours(8)), [], "");
        Assert(bare.Facts.Select(f => f.Label).SequenceEqual(new[] { "服务器时间" }) && bare.Gauges.Count == 0,
            "A machine that exposes nothing shows only its clock.");
        var full = bare with
        {
            Hostname = "zynas", SystemName = "Debian GNU/Linux 13 (trixie)", Kernel = "6.12.113+deb13-amd64",
            Architecture = "x86_64", Platform = "QEMU Standard PC (i440FX + PIIX, 1996)",
            CpuModel = "Intel(R) Core(TM) i3-4160 CPU @ 3.60GHz", CpuCores = 4,
            Load1 = 0.5, Load5 = 0.4, Load15 = 0.2,
            MemoryTotalBytes = 16L * 1024 * 1024 * 1024, MemoryAvailableBytes = 4L * 1024 * 1024 * 1024,
            SwapTotalBytes = 2L * 1024 * 1024 * 1024, SwapFreeBytes = 1L * 1024 * 1024 * 1024,
            UptimeSeconds = 90061, Temperatures = [new HostTemperature("Package id 0", 91)]
        };
        Assert(full.Facts.Select(f => f.Label).SequenceEqual(["主机名", "系统", "内核", "架构", "平台", "CPU 型号", "逻辑核心",
            "平均负载（1/5/15 分钟）", "运行时长", "服务器时间"]), "Every available identity fact appears once and in order.");
        Assert(full.LoadText.Contains("0.50 / 0.40 / 0.20") && full.LoadText.Contains("每核 0.13"), "Load text adds the per-core share.");
        Assert(full.Facts.Single(f => f.Label == "运行时长").Value.StartsWith("1 天 1 小时（起于 2026-11-24", StringComparison.Ordinal),
            "Boot time is derived from uptime.");
        Assert(full.Gauges.Count == 3 && full.Gauges[0].Label == "内存" && full.Gauges[0].Percent == 75 && full.Gauges[0].Level == "normal",
            "The memory gauge uses MemTotal minus MemAvailable.");
        Assert(full.Gauges[1].Label == "交换分区" && full.Gauges[1].Percent == 50, "The swap gauge uses SwapFree.");
        Assert(full.Gauges[2].Label == "CPU 温度 · Package id 0" && full.Gauges[2].Value == "91 °C" && full.Gauges[2].Level == "critical",
            "Temperature reuses the usage bar so a hot package is marked.");
        var warm = bare with { MemoryTotalBytes = 100, MemoryAvailableBytes = 15 };
        Assert(warm.Gauges.Single().Percent == 85 && warm.Gauges.Single().Level == "warning", "Memory above 80% warns.");
        var noSensor = bare with { TemperatureNote = "无可用传感器（虚拟化环境通常不暴露温度）" };
        Assert(noSensor.Facts.Single(f => f.Label == "CPU 温度").Value.StartsWith("无可用传感器", StringComparison.Ordinal)
            && noSensor.Gauges.Count == 0, "A machine without sensors says so instead of drawing an empty bar.");
        DiskVolume[] volumes =
        [
            new("/mnt/a", "/dev/sda1", "ext4", 2L * 1024 * 1024 * 1024 * 1024, 1024L * 1024 * 1024 * 1024, 1024L * 1024 * 1024 * 1024, 50, []),
            new("/mnt/b", "/dev/sdb1", "ext4", 1024L * 1024 * 1024 * 1024, 0, 1024L * 1024 * 1024 * 1024, 0, ["share"])
        ];
        var live = new HostInfoService(TimeProvider.System).GetInfo(volumes);
        Assert(live.DiskSummary == "2 块 · 共 3 TiB · 可用 2 TiB", "The disk summary totals the capacity table.");
        Assert(live.CpuCores > 0 && live.Facts.Any(f => f.Label == "逻辑核心") && live.Hostname.Length > 0,
            "The running machine still reports its name and core count.");
        Assert(new HostInfoService(TimeProvider.System).GetInfo([]).DiskSummary == "", "No counted disk means no disk summary row.");
        return Task.CompletedTask;
    });
    await Check("Generic settings and local branding validation", () =>
    {
        new PortalSettings().Validate();
        Reject(() => new PortalSettings { LogoUrl = "//evil.test/logo" }.Validate());
        Reject(() => new PortalSettings { AdminUsers = ["../root"] }.Validate());
        Reject(() => new PortalSettings { MaxDownloadBytes = 0 }.Validate());
        Reject(() => new PortalSettings { MaxUploadBytes = 0 }.Validate());
        Reject(() => new PortalSettings { MaxUploadBytes = PortalSettings.MaxUploadLimitBytes + 1 }.Validate());
        new PortalSettings { MaxUploadBytes = PortalSettings.MaxUploadLimitBytes }.Validate();
        Reject(() => new PortalSettings { HelperSocket = "helper.sock" }.Validate());
        new PortalSettings { HelperSocket = "/run/nasmanager/helper.sock" }.Validate();
        Reject(() => new PortalSettings { PrivateRoot = "/" }.Validate());
        Reject(() => new PortalSettings { ShareRoots = ["relative"] }.Validate());
        Reject(() => new PortalSettings { ShareRoots = ["/srv//team"] }.Validate());
        new PortalSettings { PrivateRoot = "", ShareRoots = [] }.Validate();
        new PortalSettings { ShareRoots = ["/srv/public/"] }.Validate();
        var roots = new PortalSettings { ShareRoots = ["/old"], ShareRootsText = " /new/ \n\n/new\n" };
        roots.ApplyShareRootsText();
        Assert(roots.ShareRoots.SequenceEqual(["/new"]), "The page-owned root list replaces the deployment list.");
        var disabled = new PortalSettings { ShareRoots = ["/old"], ShareRootsText = "" };
        disabled.ApplyShareRootsText();
        Assert(disabled.ShareRoots.Length == 0, "An empty page-owned list turns new shares off.");
        var fallback = new PortalSettings { ShareRoots = ["/keep"] };
        fallback.ApplyShareRootsText();
        Assert(fallback.ShareRootsText is null && fallback.ShareRoots.SequenceEqual(["/keep"]),
            "A settings file without the root key keeps the deployment values in force.");
        Assert(new PortalSettings { AdminUsers = ["bob"] }.IsAdmin("BOB"), "Configurable admin.");
        Assert(PortalSettings.ValidShareName("SS") && !PortalSettings.ValidShareName("ss/share"), "Share name validation.");
        Reject(() => new PortalSettings { Mail = new MailSettings { Host = "smtp.example.com", Username = "u", Password = "p" } }.Validate());
        Reject(() => new PortalSettings { Mail = new MailSettings { Host = "smtp://x", Username = "u", Password = "p", FromAddress = "a@b.co" } }.Validate());
        Reject(() => new PortalSettings { Mail = new MailSettings { Host = "smtp.example.com", Username = "u", Password = "p", FromAddress = "not-an-address" } }.Validate());
        Reject(() => new PortalSettings { Mail = new MailSettings { Security = "tls" } }.Validate());
        new PortalSettings { Mail = new MailSettings { Host = "smtp.example.com", Username = "u", Password = "p", FromAddress = "nas@example.com" } }.Validate();
        Assert(!new PortalSettings().Mail.Enabled, "An empty Mail section keeps recovery off.");
        Assert(PortalSettings.ValidEmail("alice@example.com") && !PortalSettings.ValidEmail("a@b") && !PortalSettings.ValidEmail("a b@c.d")
            && !PortalSettings.ValidEmail("a@-b.com") && !PortalSettings.ValidEmail(null), "Email validation.");
        return Task.CompletedTask;
    });
    await Check("Recovery codes: cooldown, budgets, attempt limits and expiry", () =>
    {
        var clock = new TestClock();
        var codes = new RecoveryCodes(clock);
        Assert(codes.Verify("alice", "123456") == RecoveryCodes.VerifyResult.Missing, "Nothing to verify before the first request.");
        Assert(codes.TryIssue("alice", "ip-a", out var first, out _) && Regex.IsMatch(first, "^[0-9]{6}$"), "The first request mints a six-digit code.");
        Assert(!codes.TryIssue("alice", "ip-a", out _, out var retry) && retry is > 0 and <= RecoveryCodes.ResendSeconds,
            "A resend inside the cooldown is refused with the remaining seconds.");
        clock.Now = clock.Now.AddSeconds(RecoveryCodes.ResendSeconds + 1);
        Assert(codes.TryIssue("alice", "ip-a", out var second, out _), "After the cooldown a new code replaces the old one.");
        Assert(codes.Verify("alice", first) == RecoveryCodes.VerifyResult.Wrong, "The replaced code is spent.");
        Assert(codes.Verify("alice", second) == RecoveryCodes.VerifyResult.Ok, "The newest code is accepted.");
        Assert(codes.Verify("alice", second) == RecoveryCodes.VerifyResult.Missing, "A code works exactly once.");
        clock.Now = clock.Now.AddSeconds(RecoveryCodes.ResendSeconds + 1);
        Assert(codes.TryIssue("alice", "ip-a", out var third, out _), "A fresh request works after a completed recovery.");
        var wrong = third == "000000" ? "000001" : "000000";
        for (var i = 0; i < RecoveryCodes.MaxAttempts; i++)
            Assert(codes.Verify("alice", wrong) == RecoveryCodes.VerifyResult.Wrong, "Wrong guesses are counted, not ignored.");
        Assert(codes.Verify("alice", third) == RecoveryCodes.VerifyResult.Missing, "The ticket dies with the attempt budget.");
        clock.Now = clock.Now.AddSeconds(RecoveryCodes.ResendSeconds + 1);
        Assert(codes.TryIssue("alice", "ip-a", out var fourth, out _), "The account can ask again after a burnt ticket.");
        clock.Now = clock.Now.AddSeconds(RecoveryCodes.CodeSeconds + 1);
        Assert(codes.Verify("alice", fourth) == RecoveryCodes.VerifyResult.Missing, "Codes expire after five minutes.");
        clock.Now = clock.Now.AddSeconds(RecoveryCodes.ResendSeconds + 1);
        Assert(codes.TryIssue("alice", "ip-a", out _, out _), "Fifth send of the hour is still allowed.");
        clock.Now = clock.Now.AddSeconds(RecoveryCodes.ResendSeconds + 1);
        Assert(!codes.TryIssue("alice", "ip-a", out _, out _), "The per-account hourly budget caps the sends.");

        var ipClock = new TestClock();
        var ipCodes = new RecoveryCodes(ipClock);
        for (var i = 0; i < RecoveryCodes.IpSendsPerHour; i++)
            Assert(ipCodes.TryIssue("user" + i, "ip-b", out _, out _), "Distinct accounts each get a slot.");
        Assert(!ipCodes.TryIssue("user-x", "ip-b", out _, out _), "The per-IP hourly budget caps the sends.");

        var cancelClock = new TestClock();
        var cancelCodes = new RecoveryCodes(cancelClock);
        Assert(cancelCodes.TryIssue("dave", "ip-c", out var cancelled, out _), "Issue before the send attempt.");
        cancelCodes.CancelIssue("dave", "ip-c");
        Assert(cancelCodes.Verify("dave", cancelled) == RecoveryCodes.VerifyResult.Missing, "A failed send must not leave a usable code.");
        Assert(cancelCodes.TryIssue("dave", "ip-c", out _, out _), "A failed send refunds the cooldown and budget slot.");
        return Task.CompletedTask;
    });
    await Check("SMTP sender speaks just enough protocol for one verification mail", async () =>
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var accepting = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var commands = new List<string>();
        var credentials = new List<string>();
        var message = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync(accepting.Token);
                using var stream = client.GetStream();
                var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
                var writer = new StreamWriter(stream, Encoding.ASCII, 1024, leaveOpen: true) { AutoFlush = true, NewLine = "\r\n" };
                async Task Send(string line) { await writer.WriteLineAsync(line); }
                await Send("220 test ESMTP");
                while (await reader.ReadLineAsync() is { } command)
                {
                    commands.Add(command);
                    if (command.StartsWith("EHLO", StringComparison.Ordinal)) { await Send("250-test"); await Send("250 AUTH LOGIN"); }
                    else if (command == "AUTH LOGIN") await Send("334 VXNlcm5hbWU6");
                    else if (credentials.Count == 0) { credentials.Add(Encoding.UTF8.GetString(Convert.FromBase64String(command))); await Send("334 UGFzc3dvcmQ6"); }
                    else if (credentials.Count == 1) { credentials.Add(Encoding.UTF8.GetString(Convert.FromBase64String(command))); await Send("235 ok"); }
                    else if (command.StartsWith("MAIL FROM", StringComparison.Ordinal)) await Send("250 ok");
                    else if (command.StartsWith("RCPT TO", StringComparison.Ordinal)) await Send("251 ok");
                    else if (command == "DATA")
                    {
                        await Send("354 go");
                        var data = new StringBuilder();
                        while (await reader.ReadLineAsync() is { } line && line != ".") data.Append(line).Append('\n');
                        message.TrySetResult(data.ToString());
                        await Send("250 queued");
                    }
                    else if (command == "QUIT") { await Send("221 bye"); break; }
                    else await Send("500 unexpected " + command);
                }
            }
            catch (Exception ex) { message.TrySetException(ex); }
            finally { listener.Stop(); }
        });
        var settings = new PortalSettings { Mail = new MailSettings { Host = "127.0.0.1", Port = port, Security = "none",
            Username = "portal", Password = "s3cret", FromAddress = "nas@example.com", FromName = "NASManager" } };
        await new SmtpEmailSender(settings, Microsoft.Extensions.Logging.Abstractions.NullLogger<SmtpEmailSender>.Instance)
            .SendAsync("alice@example.com", "042817", CancellationToken.None);
        var raw = await message.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await server;
        Assert(commands[0].StartsWith("EHLO ", StringComparison.Ordinal) && commands.Contains("AUTH LOGIN")
            && commands.Contains("MAIL FROM:<nas@example.com>") && commands.Contains("RCPT TO:<alice@example.com>"),
            "Envelope and authentication commands hit the server in order.");
        Assert(credentials.SequenceEqual(["portal", "s3cret"]), "Credentials are base64-encoded but decode to the configured pair.");
        Assert(raw.Contains("From: NASManager <nas@example.com>") && raw.Contains("To: <alice@example.com>")
            && raw.Contains("Subject: =?UTF-8?B?") && raw.Contains("Content-Transfer-Encoding: base64"),
            "Headers carry the display name, recipient and an encoded UTF-8 subject.");
        var lines = raw.Replace("\r", "").Split('\n');
        var body = string.Concat(lines.SkipWhile(l => l.Length > 0).Skip(1).Where(l => l.Length > 0));
        var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(body));
        Assert(decoded.Contains("042817") && decoded.Contains("5 分钟内有效"), "The base64 body carries the code and the TTL.");
        Assert(!message.Task.Result.Contains("s3cret"), "The mailbox password never reaches the message.");
    });
    await Check("Helper socket answers one request per connection and survives rejections", async () =>
    {
        var socketPath = Path.Combine(root, "transport.sock");
        await File.WriteAllTextAsync(socketPath, "stale");
        var actions = new List<string>();
        using var server = new HelperSocketServer(socketPath, (action, payload) =>
        {
            actions.Add(action);
            return action == "ping"
                ? Task.FromResult<object>(JsonSerializer.SerializeToElement(new { text = payload.GetProperty("text").GetString() }))
                : Task.FromException<object>(new InvalidOperationException("未知操作 " + action));
        });
        using var lifetime = new CancellationTokenSource();
        var loop = server.RunAsync(lifetime.Token);
        async Task<JsonElement> Call(string action, object? payload)
        {
            var response = await HelperSocket.RequestAsync(socketPath, JsonSerializer.Serialize(new { action, payload }), CancellationToken.None);
            using var document = JsonDocument.Parse(response);
            return document.RootElement.Clone();
        }
        Assert((await Call("ping", new { text = "hello" })).GetProperty("data").GetProperty("text").GetString() == "hello",
            "The request reaches the executor and the response comes back intact.");
        var rejected = await Call("nope", null);
        Assert(!rejected.GetProperty("ok").GetBoolean() && rejected.GetProperty("error").GetString()!.Contains("未知操作"),
            "An unknown action answers a structured rejection instead of an empty stream.");
        Assert(!(await Call("ping", new { text = new string('x', 1024 * 1024) })).GetProperty("ok").GetBoolean(),
            "Requests over 1 MiB are refused.");
        Assert((await Call("ping", new { text = "again" })).GetProperty("data").GetProperty("text").GetString() == "again",
            "Rejected requests do not kill the listener.");
        Assert(actions.SequenceEqual(["ping", "nope", "ping"]), "Requests are handled one at a time in arrival order.");
        lifetime.Cancel();
        try { await loop; }
        catch (OperationCanceledException) { }
    });
    var shareRoot = Path.Combine(root, "public");
    Directory.CreateDirectory(shareRoot);
    Directory.CreateDirectory(Path.Combine(shareRoot, "empty"));
    Directory.CreateDirectory(Path.Combine(shareRoot, "docs"));
    await File.WriteAllTextAsync(Path.Combine(shareRoot, "a.txt"), "12345");
    await File.WriteAllTextAsync(Path.Combine(shareRoot, "docs", "b.txt"), "12345");
    var browser = new FileBrowser(new PortalSettings { MaxDownloadBytes = 10 });
    await Check("File traversal and sibling prefix rejection", () =>
    {
        Reject(() => FileBrowser.Resolve(shareRoot, "../escape"));
        Reject(() => FileBrowser.Resolve(shareRoot, "/etc/passwd"));
        Reject(() => FileBrowser.Resolve(shareRoot, "docs\\b.txt"));
        Assert(!FileBrowser.IsInside(shareRoot, shareRoot + "-other"), "Sibling must not match root.");
        Assert(browser.List(shareRoot, "").Count == 3, "Directory listing.");
        return Task.CompletedTask;
    });
    await Check("Exact ZIP threshold, deduplication, empty directories and cleanup", async () =>
    {
        string temp;
        await using (var stream = await browser.CreateArchiveAsync(shareRoot, ["a.txt", "docs", "docs/b.txt", "empty"]))
        {
            temp = stream.Name;
            using var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
            Assert(zip.Entries.Sum(e => e.Length) == 10, "Exactly 10 bytes allowed.");
            Assert(zip.Entries.Count(e => e.FullName == "docs/b.txt") == 1, "No duplicate selected children.");
            Assert(zip.GetEntry("empty/") is not null, "Empty directory included.");
        }
        Assert(!File.Exists(temp), "Archive cleaned after stream closes.");
        await File.WriteAllTextAsync(Path.Combine(shareRoot, "over.txt"), "x");
        var rejected = false;
        try { await using var stream = await browser.CreateArchiveAsync(shareRoot, ["a.txt", "docs", "over.txt"]); }
        catch (PortalOperationException) { rejected = true; }
        Assert(rejected, "11 bytes must be rejected.");
        Reject(() => new FileBrowser(new PortalSettings { MaxDownloadBytes = 4 }).OpenDownload(shareRoot, "a.txt"));
        await File.WriteAllTextAsync(Path.Combine(shareRoot, "huge.txt"), "12345678901");
        Reject(() => browser.OpenDownload(shareRoot, "huge.txt"));
        rejected = false;
        try { await using var stream = await new FileBrowser(new PortalSettings { MaxArchiveEntries = 1 }).CreateArchiveAsync(shareRoot, ["docs"]); }
        catch (PortalOperationException) { rejected = true; }
        Assert(rejected, "Nested discovery must honor entry limit before queue growth.");
        File.Delete(Path.Combine(shareRoot, "over.txt"));
        File.Delete(Path.Combine(shareRoot, "huge.txt"));
    });
    await Check("Atomic upload writes, size limits, path guards and temp cleanup", async () =>
    {
        var writeRoot = Path.Combine(root, "write-share");
        Directory.CreateDirectory(Path.Combine(writeRoot, "existing-dir"));
        var writer = new FileBrowser(new PortalSettings { MaxUploadBytes = 10 });
        async Task<Exception?> CaptureWrite(string relative, byte[] content)
        {
            try
            {
                using var stream = new MemoryStream(content);
                await writer.WriteFileAsync(writeRoot, relative, stream);
                return null;
            }
            catch (Exception ex)
            {
                return ex;
            }
        }
        Assert(await CaptureWrite("new.txt", "abc"u8.ToArray()) is null, "Simple upload succeeds.");
        Assert(await File.ReadAllTextAsync(Path.Combine(writeRoot, "new.txt")) == "abc", "Simple upload content.");
        Assert(await CaptureWrite("new.txt", "updated"u8.ToArray()) is null, "Overwrite succeeds.");
        Assert(await File.ReadAllTextAsync(Path.Combine(writeRoot, "new.txt")) == "updated", "Overwrite content.");
        Assert(await CaptureWrite("dir/sub/nested.txt", "nested"u8.ToArray()) is null, "Nested upload creates directories.");
        Assert(await File.ReadAllTextAsync(Path.Combine(writeRoot, "dir", "sub", "nested.txt")) == "nested", "Nested content.");
        Assert(await CaptureWrite("exact.txt", new byte[10]) is null, "Exact size limit is allowed.");
        Assert(await CaptureWrite("short.txt", []) is PortalOperationException, "Empty upload is rejected.");
        Assert(!File.Exists(Path.Combine(writeRoot, "short.txt")), "Empty upload leaves no target.");
        Assert(await CaptureWrite("big.txt", new byte[11]) is FileUploadTooLargeException, "Over-limit upload is rejected.");
        Assert(!File.Exists(Path.Combine(writeRoot, "big.txt")), "Over-limit upload leaves no target.");
        foreach (var bad in new[] { "", "a/", "/abs.txt", "a\\b.txt", "../x.txt", "a/./b.txt", "a//b.txt", "bad\u0001.txt" })
            Assert(await CaptureWrite(bad, [1]) is PortalOperationException, "Path validation rejects: " + bad);
        if (OperatingSystem.IsWindows())
            Assert(await CaptureWrite("ads.txt:stream", [1]) is PortalOperationException, "Windows alternate data stream names are rejected.");
        var directoryError = await CaptureWrite("existing-dir", [1]);
        Assert(directoryError is IOException or UnauthorizedAccessException, "Uploading onto a directory fails.");
        Assert(Directory.Exists(Path.Combine(writeRoot, "existing-dir")), "Directory target is left intact.");
        Assert(!Directory.EnumerateFiles(writeRoot, ".nasmanager-upload-*", SearchOption.AllDirectories).Any(),
            "Temporary upload files are cleaned up after success and failure.");
    });
    await Check("Symlink rejection when OS permissions permit link creation", async () =>
    {
        var link = Path.Combine(shareRoot, "link");
        try { File.CreateSymbolicLink(link, Path.Combine(shareRoot, "a.txt")); }
        // Windows reports "insufficient privilege" as IOException unless developer mode or SeCreateSymbolicLinkPrivilege is held.
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            Console.WriteLine("  Symlink creation unavailable on this host; path guards otherwise tested.");
            return;
        }
        Reject(() => FileBrowser.Resolve(shareRoot, "link"));
        var writer = new FileBrowser(new PortalSettings { MaxUploadBytes = 100 });
        var rejectedWrite = false;
        try { await writer.WriteFileAsync(shareRoot, "link/written.txt", new MemoryStream([1])); }
        catch (Exception ex) when (ex is PortalOperationException or IOException or UnauthorizedAccessException) { rejectedWrite = true; }
        Assert(rejectedWrite && !File.Exists(Path.Combine(shareRoot, "written.txt")), "Symlinked parent rejects uploads.");
        File.Delete(link);
    });
    await Check("HTTP flows: auth, CSRF, role gating and all migrated handlers", async () =>
    {
        var repository = new DirectoryInfo(AppContext.BaseDirectory);
        while (repository is not null && !File.Exists(Path.Combine(repository.FullName, "NASManager.slnx"))) repository = repository.Parent;
        if (repository is null) throw new InvalidOperationException("Repository not found.");
        var fake = new FakeHelper(shareRoot);
        var emailPath = Path.Combine(root, "emails.json");
        fake.EmailPath = emailPath;
        var mail = new FakeEmail();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            ApplicationName = typeof(NASManager.Pages.IndexModel).Assembly.GetName().Name,
            EnvironmentName = "Development",
            ContentRootPath = Path.Combine(repository.FullName, "src", "NASManager")
        });
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Portal:ServerName"] = "Test NAS <&>",
            ["Portal:AdminUsers:0"] = "bob",
            ["Portal:PrivateRoot"] = Path.Combine(root, "private"),
            ["Portal:DataProtectionPath"] = Path.Combine(root, "keys"),
            ["Portal:ShareRoots:0"] = "/srv/nasmanager-test/public",
            ["Portal:EmailFile"] = emailPath,
            ["Portal:Mail:Host"] = "smtp.example.com",
            ["Portal:Mail:Username"] = "portal",
            ["Portal:Mail:Password"] = "secret",
            ["Portal:Mail:FromAddress"] = "nas@example.com",
            ["Portal:MaxDownloadBytes"] = "10",
        });
        builder.Services.AddSingleton<IPrivilegedClient>(fake);
        builder.Services.AddSingleton<IEmailSender>(mail);
        builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(root, "keys"))).SetApplicationName("NASManager.Tests");
        builder.Logging.ClearProviders();
        var audit = new AuditCapture();
        builder.Logging.AddProvider(audit);
        await using var app = PortalApplication.Create(builder);
        app.Urls.Add("http://127.0.0.1:0");
        await app.StartAsync();
        try
        {
            var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
            HttpClient Client() => new(new HttpClientHandler { AllowAutoRedirect = false, CookieContainer = new CookieContainer() }) { BaseAddress = new Uri(address) };
            using var alice = Client();
            using var bob = Client();
            async Task<HttpResponseMessage> Post(HttpClient client, string path, params (string Key, string Value)[] values)
            {
                var getPath = path.Split('?')[0];
                if (getPath == "/Logout") getPath = "/Browser";
                var html = await client.GetStringAsync(getPath);
                var token = Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
                Assert(token.Length > 0, "Antiforgery token rendered: " + getPath);
                return await client.PostAsync(path, new FormUrlEncodedContent(values.Select(v => new KeyValuePair<string, string>(v.Key, v.Value))
                    .Append(new("__RequestVerificationToken", WebUtility.HtmlDecode(token)))));
            }
            Assert((await alice.GetAsync("/Browser")).StatusCode == HttpStatusCode.Redirect, "Anonymous gated.");
            var loginHtml = await alice.GetStringAsync("/");
            Assert(loginHtml.Contains("Test NAS &lt;&amp;&gt;"), "Brand HTML encoded.");
            Assert(loginHtml.Contains("href=\"/Recover\""), "Recovery link shows once the mail credentials are configured.");
            Assert((await alice.GetAsync("/images/logo.svg")).StatusCode == HttpStatusCode.OK, "Static logo available.");
            Assert((await alice.PostAsync("/", new FormUrlEncodedContent([]))).StatusCode == HttpStatusCode.BadRequest, "CSRF rejected.");
            Assert((await Post(alice, "/", ("Username", "alice"), ("Password", "wrong"))).StatusCode == HttpStatusCode.OK, "Bad login remains login page.");
            var loginOk = await Post(alice, "/", ("Username", "alice"), ("Password", "test-good"));
            Assert(loginOk.StatusCode == HttpStatusCode.Redirect, "User logged in.");
            Assert(loginOk.Headers.Location!.ToString().EndsWith("/Browser", StringComparison.Ordinal), "登录后落在文件浏览器。");
            Assert((await alice.GetAsync("/")).Headers.Location!.ToString().EndsWith("/Browser", StringComparison.Ordinal), "已登录访问 / 直接进文件浏览器。");
            Assert((await alice.GetStringAsync("/Browser")).Contains("a.txt"), "Browse.");
            var plainBrowser = WebUtility.HtmlDecode(await alice.GetStringAsync("/Browser"));
            Assert(plainBrowser.Contains("entry-type") && plainBrowser.Contains("data-selection-count")
                && plainBrowser.Contains(">5 B<") && plainBrowser.Contains("TXT 文件"),
                "Browser renders the file-type column, selection counter and size formatting.");
            Assert(!plainBrowser.Contains("回到根目录")
                && WebUtility.HtmlDecode(await alice.GetStringAsync("/Browser?share=public&relative=docs")).Contains("回到根目录"),
                "The root shortcut only appears inside a subdirectory.");
            var plainMatrix = WebUtility.HtmlDecode(await alice.GetStringAsync("/Matrix"));
            Assert(plainMatrix.Contains("data-matrix-filter") && plainMatrix.Contains("filter-dialog")
                && plainMatrix.Contains("选择公共文件夹"), "Dialog column filters replace the details box for every deployment.");
            Assert((await alice.GetStringAsync("/Shares")).Contains("public"), "Shares.");
            using (var anonymous = Client())
            Assert((await alice.GetStringAsync("/Matrix")).Contains("alice"), "Matrix.");
            string[] adminPages = ["/Admin", "/Admin/Backup", "/Admin/AddUser", "/Admin/Accounts", "/Admin/CreateShare", "/Admin/Shares", "/Admin/Permissions", "/Admin/DeleteUser", "/Admin/Reset", "/Admin/Host"];
            foreach (var path in adminPages)
                Assert((await alice.GetAsync(path)).StatusCode == HttpStatusCode.Redirect, "Non-admin denied " + path + ".");
            Assert((await alice.PostAsync("/Admin/DeleteUser?handler=Delete", new FormUrlEncodedContent([]))).StatusCode == HttpStatusCode.Redirect, "Non-admin mutation denied.");
            var download = await alice.GetAsync("/Browser?handler=Download&share=public&file=a.txt");
            Assert(await download.Content.ReadAsStringAsync() == "12345", "Single-file body.");
            var denied = await alice.GetAsync("/Browser?handler=Download&share=secret&file=a.txt");
            Assert(denied.StatusCode == HttpStatusCode.BadRequest, "Unauthorized share download denied.");
            var traversal = await alice.GetAsync("/Browser?handler=Download&share=public&file=..%2Fescape");
            Assert(traversal.StatusCode == HttpStatusCode.BadRequest, "Traversal download denied.");
            var archive = await Post(alice, "/Browser?handler=Archive", ("Share", "public"), ("Selected", "a.txt"), ("Selected", "docs"));
            Assert(archive.Content.Headers.ContentType?.MediaType == "application/zip", "ZIP download type.");
            using (var zip = new ZipArchive(new MemoryStream(await archive.Content.ReadAsByteArrayAsync())))
                Assert(zip.Entries.Sum(e => e.Length) == 10, "HTTP ZIP shape.");
            var verified = await Post(alice, "/Password?handler=Verify", ("OldPassword", "test-good"));
            Assert(WebUtility.HtmlDecode(await verified.Content.ReadAsStringAsync()).Contains("原密码验证成功"), "Password verify.");
            var plainPassword = await alice.GetStringAsync("/Password");
            Assert((await Post(bob, "/", ("Username", "bob"), ("Password", "test-good"))).StatusCode == HttpStatusCode.Redirect, "Admin logged in.");
            var hubHtml = await bob.GetStringAsync("/Admin");
            Assert(hubHtml.Contains("高级管理") && adminPages.Skip(1).All(path => hubHtml.Contains(path)), "Admin hub links each split page.");
            var sharesHtml = await bob.GetStringAsync("/Admin/Shares");
            var menuStart = sharesHtml.IndexOf("id=\"admin-menu\"", StringComparison.Ordinal);
            var menuHtml = sharesHtml[menuStart..];
            menuHtml = menuHtml[..menuHtml.IndexOf("</ul>", StringComparison.Ordinal)];
            Assert(sharesHtml.Contains("data-navdrop") && adminPages.Skip(1).Append("/Logs").All(menuHtml.Contains),
                "The dropdown offers every admin sub-function and the log page.");
            Assert(!sharesHtml[(menuStart + menuHtml.Length)..].Contains("href=\"/Logs\""), "The log entry is no longer a top-level nav item.");
            Assert(sharesHtml.Contains("class=\"active\" href=\"/Admin/Shares\"") && sharesHtml.Contains("href=\"/Admin\">高级管理"),
                "The dropdown links to the hub and marks the current page.");
            Assert(!sharesHtml.Contains("<option value=\"mainshare\">"), "Read-only main share is not a deletion target.");
            var sharesText = WebUtility.HtmlDecode(sharesHtml);
            string OverviewRow(string html, string name)
            {
                var start = html.IndexOf($"<tr data-search=\"{name} ", StringComparison.Ordinal);
                return start < 0 ? "" : html[start..html.IndexOf("</tr>", start, StringComparison.Ordinal)];
            }
            var publicOverview = OverviewRow(sharesText, "public");
            var secretOverview = OverviewRow(sharesText, "secret");
            var mainOverview = OverviewRow(sharesText, "mainshare");
            Assert(sharesText.Contains("id=\"share-overview\""), "Share management opens on a full share overview.");
            Assert(publicOverview.Contains("编辑权限") && publicOverview.Contains("href=\"/Admin/Shares?ShareName=public\"")
                && publicOverview.Contains("name=\"ShareName\" value=\"public\"") && publicOverview.Contains(">删除</button>")
                && publicOverview.Contains("class=\"access-level permission-write\">写入") && publicOverview.Contains("bob")
                && publicOverview.Contains("class=\"access-level permission-read\">只读") && publicOverview.Contains("alice"),
                "Managed share rows show the access summary plus edit and delete actions.");
            Assert(secretOverview.Contains("编辑权限") && !secretOverview.Contains("alice"),
                "Access summary only lists users granted on that share.");
            Assert(mainOverview.Contains("主配置或其他目录中的共享，本页只读") && !mainOverview.Contains("编辑权限")
                && !mainOverview.Contains("name=\"ShareName\""),
                "Read-only main config shares are listed with a read-only marker and no actions.");
            var backup = await Post(bob, "/Admin/Backup");
            Assert(backup.Content.Headers.ContentType?.MediaType == "application/gzip", "Backup.");
            var add = await Post(bob, "/Admin/AddUser", ("TargetUser", "charlie"), ("Password", "new-good"), ("ConfirmPassword", "new-good"));
            Assert(add.StatusCode == HttpStatusCode.OK && fake.Actions.Contains("add-user"), "Add user handler.");
            var addPayload = fake.Calls.Last(call => call.Action == "add-user").Payload;
            Assert(addPayload.TryGetProperty("privateShare", out var privateShare)
                && privateShare.GetProperty("directoryMode").GetString() == "0700"
                && privateShare.GetProperty("createMask").GetString() == "0640",
                "A configured private root creates the personal share with fixed modes.");
            var plainPermissions = await bob.GetStringAsync("/Admin/Permissions");
            Assert(plainPermissions.Contains("data-share-filter-form") && plainPermissions.Contains("data-share-name")
                && plainPermissions.Contains("选择个人文件夹"), "Permission rows carry the share filter dialog.");
            // Copying is a draft edit: the page ships every user's levels, and nothing is saved until the form is posted.
            var permissionPostsBefore = fake.Actions.Count(a => a == "permissions");
            var copyPage = await bob.GetStringAsync("/Admin/Permissions?TargetUser=alice");
            Assert(copyPage.Contains("data-copy-source") && copyPage.Contains("data-copy-apply")
                && copyPage.Contains("id=\"permission-source-data\"")
                && fake.Actions.Count(a => a == "permissions") == permissionPostsBefore,
                "Loaded permission matrix offers a copy-from-user control without saving anything.");
            Assert(!plainPermissions.Contains("data-copy-source"), "Copy controls appear only after a target user is loaded.");
            var copySelectStart = copyPage.IndexOf("data-copy-source", StringComparison.Ordinal);
            var copySelectHtml = copyPage[copySelectStart..copyPage.IndexOf("</select>", copySelectStart, StringComparison.Ordinal)];
            Assert(copySelectHtml.Contains("<option value=\"bob\">bob</option>") && !copySelectHtml.Contains("value=\"alice\""),
                "Copy source list excludes the loaded target user.");
            var copyDataStart = copyPage.IndexOf("id=\"permission-source-data\"", StringComparison.Ordinal);
            var copyData = copyPage[(copyPage.IndexOf('>', copyDataStart) + 1)..];
            copyData = copyData[..copyData.IndexOf("</script>", StringComparison.Ordinal)];
            using (var copyDoc = JsonDocument.Parse(copyData))
            {
                var copyRoot = copyDoc.RootElement;
                Assert(copyRoot.GetProperty("alice").GetProperty("public").GetString() == "read"
                    && copyRoot.GetProperty("alice").GetProperty("secret").GetString() == "none"
                    && copyRoot.GetProperty("bob").GetProperty("public").GetString() == "write"
                    && copyRoot.GetProperty("bob").GetProperty("secret").GetString() == "write",
                    "Copy source data carries every user's direct level per managed share.");
            }
            var reset = await Post(bob, "/Admin/Reset", ("TargetUser", "alice"), ("Password", "new-good"), ("ConfirmPassword", "new-good"));
            Assert(reset.StatusCode == HttpStatusCode.OK && fake.Actions.Contains("reset-password"), "Reset handler.");
            var disable = await Post(bob, "/Admin/Accounts?handler=DisableUser", ("TargetUser", "alice"));
            Assert(disable.StatusCode == HttpStatusCode.OK && fake.Actions.Contains("set-user-enabled"), "Disable user handler.");
            var enable = await Post(bob, "/Admin/Accounts?handler=EnableUser", ("TargetUser", "alice"));
            Assert(enable.StatusCode == HttpStatusCode.OK && fake.Actions.Count(a => a == "set-user-enabled") == 2, "Enable user handler.");
            var email = await Post(bob, "/Admin/Accounts?handler=Email", ("TargetUser", "alice"), ("RecoveryEmail", "alice@example.com"));
            var emailHtml = WebUtility.HtmlDecode(await email.Content.ReadAsStringAsync());
            Assert(email.StatusCode == HttpStatusCode.OK
                && fake.Calls.Last(c => c.Action == "save-email").Payload.GetProperty("email").GetString() == "alice@example.com"
                && emailHtml.Contains("邮箱已保存") && emailHtml.Contains("id=\"user-alice\"")
                && emailHtml.Contains("alice@example.com"), "Email handler saves and lists the address.");
            var badEmail = await Post(bob, "/Admin/Accounts?handler=Email", ("TargetUser", "alice"), ("RecoveryEmail", "12345"));
            Assert(badEmail.StatusCode == HttpStatusCode.OK
                && WebUtility.HtmlDecode(await badEmail.Content.ReadAsStringAsync()).Contains("邮箱需要是有效的地址")
                && fake.Calls.Count(c => c.Action == "save-email") == 1, "Invalid email is rejected before reaching the helper.");
            var clearEmail = await Post(bob, "/Admin/Accounts?handler=Email", ("TargetUser", "alice"), ("RecoveryEmail", ""));
            var clearHtml = WebUtility.HtmlDecode(await clearEmail.Content.ReadAsStringAsync());
            Assert(clearEmail.StatusCode == HttpStatusCode.OK
                && fake.Calls.Last(c => c.Action == "save-email").Payload.GetProperty("email").GetString() == ""
                && !clearHtml.Contains("alice@example.com") && clearHtml.Contains("当前登记：未登记"), "Empty email clears the entry.");
            var permissions = await Post(bob, "/Admin/Permissions", ("TargetUser", "alice"),
                ("Permissions.Index", "2"), ("Permissions[2].Name", "public"), ("Permissions[2].Level", "write"));
            Assert(permissions.StatusCode == HttpStatusCode.OK && fake.Actions.Contains("permissions"), "Filtered indexed permissions.");
            // A browser submits Permissions.Index once per row, so every row must reach the helper.
            var multiRow = await Post(bob, "/Admin/Permissions", ("TargetUser", "alice"),
                ("Permissions.Index", "0"), ("Permissions[0].Name", "secret"), ("Permissions[0].Level", "none"),
                ("Permissions.Index", "1"), ("Permissions[1].Name", "public"), ("Permissions[1].Level", "write"));
            var multiRowHtml = WebUtility.HtmlDecode(await multiRow.Content.ReadAsStringAsync());
            Assert(multiRow.StatusCode == HttpStatusCode.OK && multiRowHtml.Contains("权限已保存")
                && fake.Calls.Last(c => c.Action == "permissions").Payload.GetProperty("permissions").EnumerateObject().Count() == 2,
                "Repeated Permissions.Index keys bind the whole matrix.");
            // An empty Permissions.Index binds a null item; the handler must reject it instead of throwing.
            var badIndex = await Post(bob, "/Admin/Permissions", ("TargetUser", "alice"), ("Permissions.Index", ""));
            var badIndexHtml = WebUtility.HtmlDecode(await badIndex.Content.ReadAsStringAsync());
            // Any admin POST re-renders the page, so the permission matrix must be rebuilt, not left empty.
            Assert(badIndex.StatusCode == HttpStatusCode.OK && badIndexHtml.Contains("权限输入无效")
                && badIndexHtml.Contains("<tr data-search=\"public\""), "Malformed permission index rejected and matrix rebuilt.");
            var deleteShare = await Post(bob, "/Admin/Shares", ("ShareName", "secret"));
            var deleteShareText = WebUtility.HtmlDecode(await deleteShare.Content.ReadAsStringAsync());
            Assert(deleteShare.StatusCode == HttpStatusCode.OK && fake.Actions.Contains("delete-share")
                && deleteShareText.Contains("共享配置已删除") && deleteShareText.Contains("id=\"share-overview\"")
                && !deleteShareText.Contains("ShareName=secret") && !deleteShareText.Contains("id=\"share-permission-table\""),
                "Deleting a share from the overview returns to the refreshed list without the removed share.");
            // Empty text fields bind as null, so the config-only path must survive a blank confirmation box.
            var configOnly = await Post(bob, "/Admin/Shares", ("ShareName", "secret"),
                ("DeleteShareDirectory", "false"), ("ShareConfirmName", ""));
            var configOnlyCall = fake.Calls.Last(c => c.Action == "delete-share");
            Assert(configOnly.StatusCode == HttpStatusCode.OK
                && !configOnlyCall.Payload.GetProperty("deleteDirectory").GetBoolean()
                && configOnlyCall.Payload.GetProperty("confirmName").GetString() == "", "Blank confirmation deletes configuration only.");
            var noPreview = await Post(bob, "/Admin/DeleteUser?handler=Delete", ("TargetUser", "charlie"), ("Fingerprint", ""));
            Assert(noPreview.StatusCode == HttpStatusCode.OK
                && WebUtility.HtmlDecode(await noPreview.Content.ReadAsStringAsync()).Contains("请先预览")
                && !fake.Actions.Contains("delete-user"), "Blank fingerprint asks for a preview instead of failing.");
            var createShare = await Post(bob, "/Admin/CreateShare", ("NewShareName", "SS"), ("NewShareParent", "/srv/nasmanager-test/public"));
            Assert(createShare.StatusCode == HttpStatusCode.OK && fake.Actions.Contains("create-share"), "Create share handler.");
            var createShareHtml = WebUtility.HtmlDecode(await createShare.Content.ReadAsStringAsync());
            Assert(createShareHtml.Contains("配置段已写入 10_portal.conf"), "Created share lands in the fixed portal file.");
            // Selecting a managed share opens its per-user permission editor and its delete controls.
            var editHtml = WebUtility.HtmlDecode(await bob.GetStringAsync("/Admin/Shares?ShareName=SS"));
            Assert(editHtml.Contains("id=\"share-permission-table\"") && editHtml.Contains("SS 的访问权限")
                && editHtml.Contains("返回共享列表")
                && editHtml.Contains("data-share-name=\"SS\" data-share-path=\"")
                && editHtml.Contains("<tr data-search=\"alice\">") && editHtml.Contains("<tr data-search=\"bob\">"),
                "Selecting a managed share opens its permission editor and delete controls.");
            var sharePermissions = await Post(bob, "/Admin/Shares?handler=Permissions", ("ShareName", "SS"),
                ("Permissions.Index", "0"), ("Permissions[0].Name", "alice"), ("Permissions[0].Level", "write"),
                ("Permissions.Index", "1"), ("Permissions[1].Name", "bob"), ("Permissions[1].Level", "none"));
            var sharePermissionsHtml = WebUtility.HtmlDecode(await sharePermissions.Content.ReadAsStringAsync());
            var sharePermissionsCall = fake.Calls.Last(c => c.Action == "share-permissions");
            Assert(sharePermissions.StatusCode == HttpStatusCode.OK && sharePermissionsHtml.Contains("权限已保存")
                && sharePermissionsCall.Payload.GetProperty("share").GetString() == "SS"
                && sharePermissionsCall.Payload.GetProperty("permissions").GetProperty("alice").GetString() == "write"
                && sharePermissionsCall.Payload.GetProperty("permissions").GetProperty("bob").GetString() == "none",
                "Share permission editor sends every submitted row in one share-permissions call.");
            var editedHtml = WebUtility.HtmlDecode(await bob.GetStringAsync("/Admin/Shares?ShareName=SS"));
            var aliceRow = editedHtml[editedHtml.IndexOf("<tr data-search=\"alice\"", StringComparison.Ordinal)..];
            aliceRow = aliceRow[..aliceRow.IndexOf("</tr>", StringComparison.Ordinal)];
            var bobRow = editedHtml[editedHtml.IndexOf("<tr data-search=\"bob\"", StringComparison.Ordinal)..];
            bobRow = bobRow[..bobRow.IndexOf("</tr>", StringComparison.Ordinal)];
            Assert(Regex.IsMatch(aliceRow, "<option value=\"write\"[^>]*selected") && Regex.IsMatch(bobRow, "<option value=\"none\"[^>]*selected"),
                "Saved share permissions are read back from the updated config.");
            var sharePermissionCalls = fake.Calls.Count(c => c.Action == "share-permissions");
            var badSharePermissions = await Post(bob, "/Admin/Shares?handler=Permissions", ("ShareName", "SS"),
                ("Permissions.Index", "0"), ("Permissions[0].Name", "alice"), ("Permissions[0].Level", "root"),
                ("Permissions.Index", "1"), ("Permissions[1].Name", "bob"), ("Permissions[1].Level", "none"));
            Assert(WebUtility.HtmlDecode(await badSharePermissions.Content.ReadAsStringAsync()).Contains("权限输入无效")
                && fake.Calls.Count(c => c.Action == "share-permissions") == sharePermissionCalls,
                "Invalid share permission level is rejected before reaching the helper.");
            var badShareIndex = await Post(bob, "/Admin/Shares?handler=Permissions", ("ShareName", "SS"), ("Permissions.Index", ""));
            Assert(WebUtility.HtmlDecode(await badShareIndex.Content.ReadAsStringAsync()).Contains("权限输入无效")
                && WebUtility.HtmlDecode(await badShareIndex.Content.ReadAsStringAsync()).Contains("<tr data-search=\"alice\">")
                && fake.Calls.Count(c => c.Action == "share-permissions") == sharePermissionCalls,
                "Malformed share permission index is rejected and the editor is rebuilt.");
            var mainShareEdit = WebUtility.HtmlDecode(await bob.GetStringAsync("/Admin/Shares?ShareName=mainshare"));
            Assert(mainShareEdit.Contains("不在可管理的配置文件中") && !mainShareEdit.Contains("id=\"share-permission-table\""),
                "Read-only main share is not editable.");
            var mainSharePost = await Post(bob, "/Admin/Shares?handler=Permissions", ("ShareName", "mainshare"),
                ("Permissions.Index", "0"), ("Permissions[0].Name", "alice"), ("Permissions[0].Level", "write"));
            Assert(WebUtility.HtmlDecode(await mainSharePost.Content.ReadAsStringAsync()).Contains("不在可管理的配置文件中"),
                "Posting permissions for a read-only main share is rejected by the helper.");
            var directoryForm = await bob.GetStringAsync("/Admin/Shares?ShareName=SS");
            Assert(directoryForm.Contains("data-delete-share") && directoryForm.Contains("name=\"DeleteShareDirectory\"")
                && directoryForm.Contains("data-share-path="), "Directory deletion controls are rendered.");
            var deleteCalls = fake.Calls.Count(c => c.Action == "delete-share");
            var mismatch = await Post(bob, "/Admin/Shares", ("ShareName", "SS"),
                ("DeleteShareDirectory", "true"), ("ShareConfirmName", "ss"));
            Assert(mismatch.StatusCode == HttpStatusCode.OK
                && WebUtility.HtmlDecode(await mismatch.Content.ReadAsStringAsync()).Contains("删除目录需要输入")
                && fake.Calls.Count(c => c.Action == "delete-share") == deleteCalls, "Wrong confirmation blocks directory deletion.");
            var withDirectory = await Post(bob, "/Admin/Shares", ("ShareName", "SS"),
                ("DeleteShareDirectory", "true"), ("ShareConfirmName", "SS"));
            var directoryCall = fake.Calls.Last(c => c.Action == "delete-share");
            var directoryHtml = await withDirectory.Content.ReadAsStringAsync();
            Assert(withDirectory.StatusCode == HttpStatusCode.OK
                && directoryCall.Payload.GetProperty("deleteDirectory").GetBoolean()
                && directoryCall.Payload.GetProperty("confirmName").GetString() == "SS"
                && !directoryHtml.Contains("<option value=\"SS\""), "Exact confirmation deletes share and directory.");
            var preview = await Post(bob, "/Admin/DeleteUser?handler=Preview", ("TargetUser", "charlie"));
            var previewHtml = await preview.Content.ReadAsStringAsync();
            var fingerprint = Regex.Match(previewHtml, "name=\"Fingerprint\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
            Assert(fingerprint.Length == 64, "Preview binds current configuration.");
            var delete = await Post(bob, "/Admin/DeleteUser?handler=Delete", ("TargetUser", "charlie"), ("Fingerprint", fingerprint));
            Assert(delete.StatusCode == HttpStatusCode.OK && fake.Actions.Contains("delete-user"), "Delete confirmed.");
            // The log viewer is admin-only and reads journald through the fixed audit-log helper action.
            Assert((await alice.GetAsync("/Logs")).StatusCode == HttpStatusCode.Redirect, "Non-admin denied the log page.");
            Assert(!(await alice.GetStringAsync("/Browser")).Contains("操作日志"), "Log page kept out of the user navigation.");
            var logs = WebUtility.HtmlDecode(await bob.GetStringAsync("/Logs"));
            Assert(logs.Contains("navdrop-parent active") && logs.Contains("class=\"active\" href=\"/Logs\""),
                "The dropdown highlights the log page it contains.");
            var logCall = fake.Calls.Last(call => call.Action == "audit-log");
            Assert(logs.Contains("action=add-user") && logs.Contains("action=login") && !logs.Contains("Privileged action"),
                "Default scope lists only audit entries.");
            Assert(logCall.Payload.GetProperty("scope").GetString() == "audit" && logCall.Payload.GetProperty("days").GetInt32() == 7
                && logCall.Payload.GetProperty("rows").GetInt32() == 400, "Log page requests the default window through the helper.");
            var allLogs = WebUtility.HtmlDecode(await bob.GetStringAsync("/Logs?scope=all&days=30"));
            var allCall = fake.Calls.Last(call => call.Action == "audit-log");
            Assert(allLogs.Contains("Privileged action") && allCall.Payload.GetProperty("scope").GetString() == "all"
                && allCall.Payload.GetProperty("days").GetInt32() == 30, "Wider scope and window reach the helper.");
            var filtered = WebUtility.HtmlDecode(await bob.GetStringAsync("/Logs?keyword=add-user"));
            Assert(filtered.Contains("action=add-user") && !filtered.Contains("action=login"), "Keyword filters the rendered rows.");
            var badWindow = await bob.GetStringAsync("/Logs?days=999&scope=bogus");
            var badWindowCall = fake.Calls.Last(call => call.Action == "audit-log");
            Assert(badWindowCall.Payload.GetProperty("days").GetInt32() == 7 && badWindowCall.Payload.GetProperty("scope").GetString() == "audit"
                && Regex.Match(badWindow, "<option value=\"(\\d+)\"[^>]*selected").Groups[1].Value == "7"
                && Regex.Match(badWindow, "<option value=\"(audit|all)\"[^>]*selected").Groups[1].Value == "audit",
                "Out-of-range query falls back to the default window.");
            var longKeyword = WebUtility.HtmlDecode(await bob.GetStringAsync("/Logs?keyword=" + new string('x', 65)));
            Assert(longKeyword.Contains("关键词过长"), "Over-long keyword is refused by the helper contract.");
            Assert((await bob.GetStringAsync("/Admin")).Contains("操作日志"), "Administrator navigation offers the log page.");

            // Capacity comes from the filesystem itself, so only the share snapshot crosses into the helper.
            Assert((await alice.GetAsync("/Admin/Host")).StatusCode == HttpStatusCode.Redirect, "Non-admin denied the host page.");
            var diskCalls = fake.Actions.Count;
            var disk = WebUtility.HtmlDecode(await bob.GetStringAsync("/Admin/Host"));
            Assert(disk.Contains("磁盘容量") && Regex.IsMatch(disk, @"<progress value=""\d+"" max=""100"">")
                && Regex.IsMatch(disk, @"<td class=""usage (normal|warning|critical)"">"), "Host page renders one capacity row per volume.");
            Assert(disk.Contains("主机信息") && disk.Contains("系统与处理器") && disk.Contains("资源占用")
                && disk.Contains("逻辑核心") && Regex.IsMatch(disk, @"<th>[^<]*</th><td>[^<]+</td>"),
                "Host page shows its identity and CPU facts with the resource card.");
            Assert(fake.Actions.Skip(diskCalls).SequenceEqual(new[] { "snapshot" }), "Host page never calls a privileged action.");
            var diskRow = Regex.Match(disk, @"<td class=""usage [^""]*"">.*?<td>(?<shares>[^<]*)</td>", RegexOptions.Singleline).Groups["shares"].Value;
            // The earlier deletions in this group really removed secret and SS, so only the surviving shares are grouped.
            Assert(diskRow.Contains("public") && diskRow.Contains("mainshare") && !diskRow.Contains("secret"),
                "Every share on the same volume is grouped into one row.");
            Assert(!disk.Contains("无法统计的共享"), "Configured share paths resolve to a readable volume.");
            Assert(DiskVolume.FormatSize(0) == "0 B" && DiskVolume.FormatSize(1023) == "1023 B"
                && DiskVolume.FormatSize(1024L * 1024 * 1024 * 1024 * 3 + 1024L * 1024 * 1024 * 512) == "3.5 TiB",
                "Capacity uses binary units up to TiB.");

            var change = await Post(alice, "/Password", ("OldPassword", "test-good"), ("NewPassword", "new-good"), ("ConfirmPassword", "new-good"));
            Assert(change.StatusCode == HttpStatusCode.Redirect && fake.Actions.Contains("change-password"), "Change password re-verifies and signs out.");
            Assert((await alice.GetAsync("/Browser")).StatusCode == HttpStatusCode.Redirect, "Password change signs out.");

            // Email recovery: the public page must only ever reveal the masked address of a registered account.
            var reSave = await Post(bob, "/Admin/Accounts?handler=Email", ("TargetUser", "alice"), ("RecoveryEmail", "alice@example.com"));
            Assert(reSave.StatusCode == HttpStatusCode.OK, "Email re-registered for the recovery flow.");
            using var anon = Client();
            Assert((await anon.GetAsync("/Recover")).StatusCode == HttpStatusCode.OK, "Recovery page opens without a session.");
            var recoverPage = WebUtility.HtmlDecode(await anon.GetStringAsync("/Recover"));
            Assert(recoverPage.Contains("先确认登记的找回邮箱") && !recoverPage.Contains("需由管理员"),
                "The recovery page no longer tells visitors to have an admin register the mailbox first.");
            var unknown = await Post(anon, "/Recover?handler=Lookup", ("Username", "nobody"));
            var unknownHtml = WebUtility.HtmlDecode(await unknown.Content.ReadAsStringAsync());
            Assert(unknown.StatusCode == HttpStatusCode.OK
                && unknownHtml.Contains("尚未登记找回邮箱") && unknownHtml.Contains("联系管理员")
                && !unknownHtml.Contains("邮箱验证码") && mail.Sent.Count == 0,
                "An account without a registered mailbox is told to contact the administrator.");
            var adminTry = await Post(anon, "/Recover?handler=Lookup", ("Username", "bob"));
            var adminTryHtml = WebUtility.HtmlDecode(await adminTry.Content.ReadAsStringAsync());
            Assert(adminTry.StatusCode == HttpStatusCode.OK && mail.Sent.Count == 0
                && adminTryHtml.Contains("尚未登记找回邮箱"),
                "Administrators without a registered mailbox get the same contact prompt.");
            var adminEmail = await Post(bob, "/Admin/Accounts?handler=Email", ("TargetUser", "bob"), ("RecoveryEmail", "bob@example.com"));
            Assert(adminEmail.StatusCode == HttpStatusCode.OK, "Admin mailbox registered for the exclusion check.");
            var adminRegistered = await Post(anon, "/Recover?handler=Lookup", ("Username", "bob"));
            var adminRegisteredHtml = WebUtility.HtmlDecode(await adminRegistered.Content.ReadAsStringAsync());
            Assert(adminRegistered.StatusCode == HttpStatusCode.OK && mail.Sent.Count == 0
                && adminRegisteredHtml.Contains("如果该账号已登记邮箱") && !adminRegisteredHtml.Contains("bob@example.com"),
                "A registered admin still gets the generic line, no address and no mail.");
            var clearAdminEmail = await Post(bob, "/Admin/Accounts?handler=Email", ("TargetUser", "bob"), ("RecoveryEmail", ""));
            Assert(clearAdminEmail.StatusCode == HttpStatusCode.OK, "Admin mailbox cleared again.");
            var lookup = await Post(anon, "/Recover?handler=Lookup", ("Username", "alice"));
            var lookupHtml = WebUtility.HtmlDecode(await lookup.Content.ReadAsStringAsync());
            Assert(lookup.StatusCode == HttpStatusCode.OK && mail.Sent.Count == 0
                && lookupHtml.Contains("该账号登记的找回邮箱") && lookupHtml.Contains("alice@example.com")
                && lookupHtml.Contains("发送验证码"),
                "Looking up a username shows its registered address before any mail is sent.");
            var request = await Post(anon, "/Recover?handler=Send", ("Username", "alice"));
            var requestHtml = WebUtility.HtmlDecode(await request.Content.ReadAsStringAsync());
            Assert(request.StatusCode == HttpStatusCode.OK && mail.Sent.Count == 1 && mail.Sent[0].Address == "alice@example.com"
                && Regex.IsMatch(mail.Sent[0].Code, "^[0-9]{6}$")
                && requestHtml.Contains("验证码已发送至 alice@example.com") && !requestHtml.Contains("a***@example.com")
                && requestHtml.Contains("邮箱验证码") && requestHtml.Contains("重置密码"),
                "The mailed code goes to the registered address, which the page shows in full.");
            var resetsBefore = fake.Calls.Count(c => c.Action == "reset-password");
            var wrongCode = await Post(anon, "/Recover?handler=Confirm", ("Username", "alice"),
                ("Code", mail.Sent[0].Code == "000000" ? "111111" : "000000"),
                ("Password", "recovered-good"), ("ConfirmPassword", "recovered-good"));
            Assert(wrongCode.StatusCode == HttpStatusCode.OK
                && WebUtility.HtmlDecode(await wrongCode.Content.ReadAsStringAsync()).Contains("验证码不正确或已过期")
                && fake.Calls.Count(c => c.Action == "reset-password") == resetsBefore, "A wrong code never reaches the helper.");
            var recover = await Post(anon, "/Recover?handler=Confirm", ("Username", "alice"),
                ("Code", mail.Sent[0].Code), ("Password", "recovered-good"), ("ConfirmPassword", "recovered-good"));
            var recoverCall = fake.Calls.Last(c => c.Action == "reset-password");
            Assert(recover.StatusCode == HttpStatusCode.Redirect
                && recover.Headers.Location!.ToString().Contains("recovered=1")
                && recoverCall.Payload.GetProperty("user").GetString() == "alice"
                && recoverCall.Payload.GetProperty("password").GetString() == "recovered-good",
                "The mailed code resets the password through the helper.");
            using var fresh = Client();
            Assert(WebUtility.HtmlDecode(await fresh.GetStringAsync("/?recovered=1")).Contains("密码已重置"),
                "The login page confirms the completed recovery.");
            var reused = await Post(anon, "/Recover?handler=Confirm", ("Username", "alice"),
                ("Code", mail.Sent[0].Code), ("Password", "again-good"), ("ConfirmPassword", "again-good"));
            Assert(reused.StatusCode == HttpStatusCode.OK
                && WebUtility.HtmlDecode(await reused.Content.ReadAsStringAsync()).Contains("验证码不正确或已过期")
                && fake.Calls.Count(c => c.Action == "reset-password") == resetsBefore + 1, "A recovery code works exactly once.");

            Assert((await Post(bob, "/Logout")).StatusCode == HttpStatusCode.Redirect, "Logout.");
            string[] Audits(string action) => [.. audit.Lines.Where(l => l.Contains("AUDIT ") && l.Contains("action=" + action + " "))];
            // Sign-in has no identity yet, so the attempted name is recorded as the target.
            Assert(Audits("login").Count(l => l.Contains("actor=anonymous") && l.Contains("target=alice") && l.Contains("ip=127.0.0.1")) == 1
                && Audits("login").Count(l => l.Contains("target=bob")) == 1, "Each successful login is audited once with target and ip.");
            Assert(Audits("login-failed").Any(l => l.Contains("target=alice")), "Failed login is audited.");
            Assert(Audits("add-user").Any(l => l.Contains("actor=bob") && l.Contains("target=charlie")), "User creation is audited.");
            Assert(Audits("delete-user").Any(l => l.Contains("actor=bob") && l.Contains("target=charlie")), "User deletion is audited.");
            Assert(Audits("permissions").Any(l => l.Contains("target=alice")), "Permission change is audited.");
            Assert(Audits("share-permissions").Any(l => l.Contains("actor=bob") && l.Contains("target=SS")), "Share permission change is audited.");
            Assert(Audits("create-share").Any(l => l.Contains("target=SS")), "Directory creation is audited with the share name.");
            Assert(Audits("delete-share").Any(l => l.Contains("target=SS") && l.Contains("目录")), "Directory deletion is audited with its result.");
            Assert(Audits("change-password").Any(l => l.Contains("actor=alice") && l.Contains("target=alice")), "Password change is audited.");
            Assert(Audits("recover-code").Any(l => l.Contains("actor=anonymous") && l.Contains("target=alice") && l.Contains("ip=127.0.0.1")),
                "A dispatched recovery code is audited.");
            Assert(Audits("recover-failed").Any(l => l.Contains("target=alice")), "Rejected recovery codes are audited.");
            Assert(Audits("password-recover").Any(l => l.Contains("actor=anonymous") && l.Contains("target=alice") && l.Contains("成功")),
                "A completed recovery is audited.");
            Assert(Audits("recover-code").All(l => !l.Contains("bob")), "Refused admin recovery leaves no send audit.");
            Assert(!audit.Lines.Any(l => l.Contains("test-good") || l.Contains("new-good") || l.Contains("wrong")),
                "Audit lines never carry passwords.");
        }
        finally { await app.StopAsync(); }
    });
                        await Check("A malformed settings file names itself instead of failing silently", () =>
    {
        var badFile = Path.Combine(root, "bad-etc", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(badFile)!);
        File.WriteAllText(badFile, "{ not json");
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            ApplicationName = typeof(NASManager.Pages.IndexModel).Assembly.GetName().Name,
            EnvironmentName = "Development",
            ContentRootPath = AppContext.BaseDirectory
        });
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["Portal:SettingsFile"] = badFile });
        try
        {
            PortalApplication.Create(builder);
            throw new InvalidOperationException("Expected the malformed file to stop startup.");
        }
        catch (InvalidOperationException ex)
        {
            Assert(ex.Message.Contains(badFile, StringComparison.OrdinalIgnoreCase), "The startup error names the settings file: " + ex.Message);
        }
        return Task.CompletedTask;
    });
    Console.WriteLine($"All {passed} test groups passed.");
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex);
    return 1;
}
finally { Directory.Delete(root, recursive: true); }


/// <summary>HttpContent without a length so the request goes out chunked and exercises streaming size limits.</summary>
sealed class ChunkedContent(byte[] content) : HttpContent
{
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        => stream.WriteAsync(content, 0, content.Length);

    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }
}

sealed class AuditCapture : ILoggerProvider, ILogger
{
    private readonly object gate = new();
    private readonly List<string> lines = [];

    public IReadOnlyList<string> Lines
    {
        get
        {
            lock (gate) return [.. lines];
        }
    }

    public ILogger CreateLogger(string categoryName) => this;
    public void Dispose() { }
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        var line = formatter(state, exception) + (exception is null ? "" : " || " + exception.GetType().Name + ": " + exception.Message);
        lock (gate) lines.Add(line);
    }
}

/// <summary>Replays the snapshot response so the disk report can be built without a live Samba.</summary>
sealed class SnapshotHelper(string content) : IPrivilegedClient
{
    public Task<JsonElement> InvokeAsync(string action, object? payload = null, CancellationToken cancellationToken = default)
        => Task.FromResult(JsonSerializer.SerializeToElement(new
        {
            files = new Dictionary<string, string> { ["disk.conf"] = content },
            managedFiles = new[] { "disk.conf" }
        }));
}
sealed class TestClock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2026, 11, 27, 8, 0, 0, TimeSpan.Zero);
    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>Records what would have been mailed; the real sender talks SMTP and is exercised separately.</summary>
sealed class FakeEmail : IEmailSender
{
    public bool Enabled => true;
    public List<(string Address, string Code)> Sent { get; } = [];
    public Task SendAsync(string address, string code, CancellationToken cancellationToken)
    {
        Sent.Add((address, code));
        return Task.CompletedTask;
    }
}

sealed class StubHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        => send(request, cancellationToken);
}

sealed class StubHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
{
    public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
}

sealed class FakeHelper(string root, bool includeWriteListShare = false) : IPrivilegedClient
{
    private readonly Dictionary<string, string> files = CreateFiles(root, includeWriteListShare);
    private static Dictionary<string, string> CreateFiles(string root, bool includeWriteListShare)
    {
        var files = new Dictionary<string, string>
        {
            ["public.conf"] = $"[public]\npath = {root}\nvalid users = alice bob\nwrite list = bob\n",
            ["secret.conf"] = $"[secret]\npath = {root}\nvalid users = bob\nwrite list = bob\n",
            ["smb.conf"] = $"[global]\nworkgroup = WORKGROUP\n[mainshare]\npath = {root}\nvalid users = bob\n"
        };
        if (includeWriteListShare)
            files["teamwrite.conf"] = $"[teamwrite]\npath = {root}\nvalid users = bob\nwrite list = alice\n";
        return files;
    }
    private readonly List<string> users = ["alice", "bob"];
    // journald is unreachable in tests, so the fake replays the newest-first shape of the real audit-log response.
    private static readonly (string Time, string Text)[] LogLines =
    [
        ("2026-01-01T10:00:00.000000+08:00", "AUDIT actor=bob ip=192.168.18.12 action=add-user target=carol result=用户已创建。"),
        ("2026-01-01T09:30:00.000000+08:00", "Privileged action snapshot completed"),
        ("2026-01-01T09:00:00.000000+08:00", "AUDIT actor=anonymous ip=192.168.18.12 action=login target=bob result=登录成功。")
    ];

    public List<string> Actions { get; } = [];
    public string? SettingsPath { get; set; }
    public string? EmailPath { get; set; }
    private readonly Dictionary<string, string> emails = new(StringComparer.Ordinal);
    public List<(string Action, JsonElement Payload)> Calls { get; } = [];
    public void AddUser(string user) => users.Add(user);
    public Task<JsonElement> InvokeAsync(string action, object? payload = null, CancellationToken cancellationToken = default)
    {
        Actions.Add(action);
        var input = JsonSerializer.SerializeToElement(payload);
        Calls.Add((action, input));
        string User() => input.GetProperty("user").GetString()!;
        object result;
        switch (action)
        {
            case "snapshot": result = new { files, managedFiles = new[] { "public.conf", "secret.conf", "10_portal.conf" } }; break;
            case "users": result = users; break;
            case "verify": result = users.Contains(User()) && input.GetProperty("password").GetString() == "test-good"; break;
            case "add-user": users.Add(User()); result = "用户已创建。"; break;
            case "sync-user":
                var syncUser = User();
                var syncEnabled = input.GetProperty("enabled").GetBoolean();
                if (syncUser == "bob" && !syncEnabled) throw new PortalOperationException("不允许禁用管理员账户。");
                var syncCreated = !users.Contains(syncUser);
                if (syncCreated) users.Add(syncUser);
                var syncPrivateShare = syncCreated && input.TryGetProperty("privateShare", out _);
                var syncMessage = syncCreated
                    ? (syncEnabled ? "用户已创建并启用。" : "用户已创建并设为禁用。")
                    : (syncEnabled ? "用户密码和启用状态已同步。" : "用户密码已同步，账户已禁用。");
                if (syncPrivateShare)
                    syncMessage = syncMessage.TrimEnd('。') + "；已创建个人目录并写入 09_user_private.conf，配置已生效。";
                result = new
                {
                    user = syncUser,
                    created = syncCreated,
                    enabled = syncEnabled,
                    message = syncMessage
                };
                break;
            case "reset-password": result = "密码已重置。"; break;
            case "delete-share":
                var target = input.GetProperty("share").GetString()!;
                var sources = files.Where(f => ConfigEditor.ShareNames(f.Value).Contains(target, StringComparer.OrdinalIgnoreCase)).ToArray();
                if (sources.Length != 1) throw new PortalOperationException("共享不存在，或不在可管理的配置文件中。");
                var withDirectory = input.TryGetProperty("deleteDirectory", out var flag) && flag.GetBoolean();
                if (withDirectory && !string.Equals(input.TryGetProperty("confirmName", out var confirm) ? confirm.GetString() : null,
                    target, StringComparison.Ordinal))
                    throw new PortalOperationException("删除目录必须输入完全一致的共享名确认。");
                files[sources[0].Key] = ConfigEditor.RemoveSection(sources[0].Value, target);
                result = withDirectory ? $"共享配置和目录 /srv/nasmanager-test/{target} 已删除。" : "共享配置已删除。"; break;
            case "create-share":
                var shareName = input.GetProperty("share").GetString()!;
                var parent = input.GetProperty("parent").GetString()!;
                var owner = input.GetProperty("owner").GetString()!;
                files["10_portal.conf"] = ConfigEditor.UpsertSection(files.GetValueOrDefault("10_portal.conf", ""),
                    ConfigEditor.NewShareSection(shareName, parent.TrimEnd('/') + "/" + shareName, owner, "0644", "0755"));
                result = $"共享 {shareName} 已创建，配置段已写入 10_portal.conf。"; break;
            case "set-user-enabled": result = "用户状态已更新。"; break;
            case "change-password":
                if (input.GetProperty("oldPassword").GetString() != "test-good") throw new PortalOperationException("原密码错误。");
                result = "密码已修改。"; break;
            case "permissions":
                foreach (var choice in input.GetProperty("permissions").EnumerateObject())
                {
                    // The real helper edits whichever file owns the section and refuses an unknown share.
                    var source = files.Keys.FirstOrDefault(file => files[file].Contains($"[{choice.Name}]"))
                        ?? throw new PortalOperationException($"未找到共享段：{choice.Name}");
                    files[source] = ConfigEditor.SetPermission(files[source], choice.Name, User(), choice.Value.GetString()!);
                }
                result = "权限已保存。"; break;
            case "share-permissions":
                var shareTarget = input.GetProperty("share").GetString()!;
                var shareSources = files.Where(f => f.Key != "smb.conf"
                        && ConfigEditor.ShareNames(f.Value).Contains(shareTarget, StringComparer.OrdinalIgnoreCase))
                    .ToArray();
                if (shareSources.Length != 1) throw new PortalOperationException("共享不存在，或不在可管理的配置文件中。");
                var shareUpdated = shareSources[0].Value;
                foreach (var choice in input.GetProperty("permissions").EnumerateObject())
                    shareUpdated = ConfigEditor.SetPermission(shareUpdated, shareTarget, choice.Name, choice.Value.GetString()!);
                if (shareUpdated == shareSources[0].Value) { result = "权限未变化。"; break; }
                files[shareSources[0].Key] = shareUpdated;
                result = "权限已保存，Samba 配置已验证并重载。"; break;
            case "preview-delete":
                result = new { fingerprint = ConfigEditor.Fingerprint(files, User()), files = Array.Empty<object>() }; break;
            case "delete-user":
                if (input.GetProperty("fingerprint").GetString() != ConfigEditor.Fingerprint(files, User())) throw new PortalOperationException("预览已失效。");
                users.Remove(User());
                emails.Remove(User());
                if (EmailPath is not null) File.WriteAllText(EmailPath, JsonSerializer.Serialize(emails));
                result = "用户已删除。"; break;
            case "save-email":
                var emailUser = User();
                if (!users.Contains(emailUser)) throw new PortalOperationException("只能用已存在的门户账户登记邮箱。");
                var email = (input.TryGetProperty("email", out var emailValue) ? emailValue.GetString() : null)?.Trim() ?? "";
                if (email.Length > 0 && !PortalSettings.ValidEmail(email))
                    throw new PortalOperationException("邮箱地址无效。");
                if (email.Length == 0) emails.Remove(emailUser); else emails[emailUser] = email;
                if (EmailPath is null) throw new InvalidOperationException("The fake has no email path.");
                File.WriteAllText(EmailPath, JsonSerializer.Serialize(emails));
                result = email.Length == 0 ? "邮箱已清除。" : "邮箱已保存。"; break;
            case "audit-log":
                var logScope = input.GetProperty("scope").GetString()!;
                var logKeyword = input.GetProperty("keyword").GetString()!;
                if (logScope is not ("audit" or "all")) throw new PortalOperationException("日志范围无效。");
                if (logKeyword.Length > 64 || logKeyword.Any(char.IsControl)) throw new PortalOperationException("关键词过长或含控制字符。");
                var logRows = input.GetProperty("rows").GetInt32();
                var logMatches = LogLines.Where(l => (logScope == "all" || l.Text.StartsWith("AUDIT ", StringComparison.Ordinal))
                        && (logKeyword.Length == 0 || l.Time.Contains(logKeyword, StringComparison.Ordinal) || l.Text.Contains(logKeyword, StringComparison.Ordinal)))
                    .Take(logRows).Select(l => new { time = l.Time, text = l.Text }).ToArray();
                result = new { entries = logMatches, truncated = false, days = input.GetProperty("days").GetInt32(), scope = logScope, keyword = logKeyword };
                break;
            case "backup":
                using (var buffer = new MemoryStream())
                {
                    using (var gzip = new GZipStream(buffer, CompressionMode.Compress, leaveOpen: true)) gzip.Write("backup"u8);
                    result = new { content = Convert.ToBase64String(buffer.ToArray()) };
                }
                break;
            case "save-settings":
                // Mirrors the real helper: binding the request to the fixed payload type is what keeps every
                // deployment-owned key out of the file, so the fake must not accept a looser shape.
                var written = JsonSerializer.Deserialize<SettingsFilePayload>(input.GetRawText(), new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                })!;
                if (SettingsPath is null) throw new InvalidOperationException("The fake has no settings path.");
                File.WriteAllText(SettingsPath, JsonSerializer.Serialize(written, new JsonSerializerOptions
                {
                    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                    Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
                }));
                result = "设置已保存，刷新页面后立即生效。"; break;
            default: throw new PortalOperationException("Unexpected fake action: " + action);
        }
        return Task.FromResult(JsonSerializer.SerializeToElement(result));
    }
}

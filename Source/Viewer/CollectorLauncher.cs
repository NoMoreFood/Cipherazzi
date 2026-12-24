using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.MemoryMappedFiles;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Cipherazzi.Viewer;

internal enum CollectorTraffic { Combined, Network, Loopback }

// What to run the collector for. Arguments appear only where they differ from the collector's own defaults.
internal sealed record CollectorOptions
{
    public const int MaximumDurationSeconds = 365 * 24 * 60 * 60;
    public const int DefaultBodyKilobytes = 64;
    public const int MaximumBodyKilobytes = 16384;
    public const int DefaultHttpSpyDays = 7;
    public const int DefaultHttpSpyMegabytes = 1024;
    public const int DefaultRetentionDays = 30;
    public const int MaximumRetentionDays = 36500;
    public const int DefaultRetentionMegabytes = 512;
    public const int MaximumRetentionMegabytes = 1048576;
    public const int DefaultMaxFlows = 32768;
    public const int MaximumFlows = 1000000;
    public const int DefaultBufferMegabytes = 128;
    public const int MaximumBufferMegabytes = 4096;

    private static readonly CollectorOptions Defaults = new();
    public string Journal { get; init; } = "";
    public long? ReplaceSchema { get; init; }
    public bool Live { get; init; } = true;
    public string Replay { get; init; } = "";
    public string KeyLog { get; init; } = "";
    public string TargetApp { get; init; } = "";
    public CollectorTraffic Traffic { get; init; }
    public int DurationSeconds { get; init; }
    public bool Processes { get; init; } = true;
    public bool Http { get; init; } = true;
    public bool ClassifyRaw { get; init; }
    public bool Schannel { get; init; }
    public uint LdapSpyPid { get; init; }
    public bool EndpointOnly { get; init; }
    public bool HttpSpy { get; init; }
    public bool Credentials { get; init; }
    public int BodyKilobytes { get; init; } = DefaultBodyKilobytes;
    public int HttpSpyDays { get; init; } = DefaultHttpSpyDays;
    public int HttpSpyMegabytes { get; init; } = DefaultHttpSpyMegabytes;
    public int RetentionDays { get; init; } = DefaultRetentionDays;
    public int RetentionMegabytes { get; init; } = DefaultRetentionMegabytes;
    public int MaxFlows { get; init; } = DefaultMaxFlows;
    public int BufferMegabytes { get; init; } = DefaultBufferMegabytes;

    // Capturing live traffic needs an administrator; replaying a file does not.
    public bool NeedsElevation => Live;

    public string? Validate()
    {
        if (new[] { Journal, Replay, KeyLog, TargetApp }.Any(path => path.Contains('"')))
            return "Paths cannot contain double quotes.";
        if (Journal.Length == 0)
            return "Choose the journal file to write.";

        // The journal's own folder is created on demand, but not a whole missing path.
        try
        {
            var folder = Path.GetDirectoryName(Path.GetFullPath(Journal));
            if (!Directory.Exists(folder) && !Directory.Exists(Path.GetDirectoryName(folder)))
                return "The journal folder cannot be created because its parent does not exist.";
        }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return "The journal path is not valid.";
        }
        if (!Live && (Replay.Length == 0 || !File.Exists(Replay)))
            return "Choose an existing capture file to replay.";
        if (KeyLog.Length > 0 && !HttpSpy)
            return "A key log requires HTTP Spy.";
        if (!Live && KeyLog.Length > 0 && !File.Exists(KeyLog))
            return "The key log file does not exist.";
        if (TargetApp.Length > 0 && (!Live || !HttpSpy || KeyLog.Length == 0 || !File.Exists(TargetApp)))
            return "Launching a target needs live HTTP Spy, a key log path, and an existing application.";
        if (KeyLog.Length > 0)
        {
            try
            {
                var keyPath = Path.GetFullPath(KeyLog);
                if (keyPath.Equals(Path.GetFullPath(Journal), StringComparison.OrdinalIgnoreCase) ||
                    !Live && keyPath.Equals(Path.GetFullPath(Replay), StringComparison.OrdinalIgnoreCase))
                    return "The key log must use a different file from the journal and capture.";
            }
            catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
            { return "The key log path is not valid."; }
        }
        if (Credentials && !HttpSpy)
            return "Credential headers are kept only when HTTP Spy is on.";
        if (!Live && LdapSpyPid != 0)
            return "LDAP Spy requires a live capture.";
        if (EndpointOnly && !Schannel && LdapSpyPid == 0)
            return "Endpoint-only collection needs Schannel events or an LDAP Spy PID.";
        if (EndpointOnly && HttpSpy)
            return "HTTP Spy decodes packets, so it cannot run with endpoint-only collection.";
        if (Traffic != CollectorTraffic.Combined && (EndpointOnly || !Live))
            return "Choosing traffic applies to live packet capture.";
        return null;
    }

    // An unfinished path still appears in the command line preview as typed.
    private static string Full(string path)
    {
        try { return path.Length == 0 ? path : Path.GetFullPath(path); }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return path;
        }
    }

    public List<string> Arguments()
    {
        string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
        var arguments = new List<string> { "--db", Full(Journal) };
        if (ReplaceSchema is { } version)
            arguments.AddRange(["--replace-schema", version.ToString(CultureInfo.InvariantCulture)]);
        if (!Live)
        {
            // A captured file has no live processes to attribute.
            arguments.AddRange(["--replay", Full(Replay), "--no-process"]);
        }
        else
        {
            if (Traffic != CollectorTraffic.Combined)
                arguments.Add(Traffic == CollectorTraffic.Loopback ? "--loopback-only" : "--no-loopback");
            if (DurationSeconds > 0)
                arguments.AddRange(["--duration", Number(DurationSeconds)]);
            if (!Processes)
                arguments.Add("--no-process");
            if (Schannel)
                arguments.Add("--schannel");
            if (LdapSpyPid != 0)
                arguments.AddRange(["--ldap-spy-pid", LdapSpyPid.ToString(CultureInfo.InvariantCulture)]);
            if (EndpointOnly)
                arguments.Add("--endpoint-only");
            if (MaxFlows != Defaults.MaxFlows)
                arguments.AddRange(["--max-flows", Number(MaxFlows)]);
            if (BufferMegabytes != Defaults.BufferMegabytes)
                arguments.AddRange(["--buffer-mb", Number(BufferMegabytes)]);
        }
        if (!Http)
            arguments.Add("--no-http");
        if (ClassifyRaw)
            arguments.Add("--classify-raw");
        if (HttpSpy)
        {
            arguments.Add("--httpspy");
            if (KeyLog.Length > 0)
                arguments.AddRange(["--keylog", Full(KeyLog)]);
            if (Credentials)
                arguments.Add("--httpspy-credentials");
            if (BodyKilobytes != Defaults.BodyKilobytes)
                arguments.AddRange(["--httpspy-body-kb", Number(BodyKilobytes)]);
            if (HttpSpyDays != Defaults.HttpSpyDays)
                arguments.AddRange(["--httpspy-retention-days", Number(HttpSpyDays)]);
            if (HttpSpyMegabytes != Defaults.HttpSpyMegabytes)
                arguments.AddRange(["--httpspy-retention-mb", Number(HttpSpyMegabytes)]);
        }
        if (RetentionDays != Defaults.RetentionDays)
            arguments.AddRange(["--retention-days", Number(RetentionDays)]);
        if (RetentionMegabytes != Defaults.RetentionMegabytes)
            arguments.AddRange(["--retention-mb", Number(RetentionMegabytes)]);
        return arguments;
    }

    public string CommandLine(string collector) => string.Join(' ', new[] { collector }.Concat(Arguments())
        .Select(token => token.Length == 0 || token.IndexOfAny([' ', '\t']) >= 0 ? "\"" + token + "\"" : token));
}

internal enum CollectorState { Absent, Stopped, Starting, Running, Stopping, Standalone }

internal sealed record CollectorStatus(CollectorState State, string? CommandLine = null)
{
    private const string ServiceName = "Cipherazzi";
    private const int AccessDenied = 5;
    private const int AlreadyRunning = 1056;
    private const int ServiceNotInstalled = 1060;

    public static string DefaultJournal => Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.CommonApplicationData), "Cipherazzi", "capture.db");

    // Keep UI checks independent of services and captures on the test machine.
    internal static Func<CollectorStatus> Probe { get; set; } = Inspect;
    internal static Action StartService { get; set; } = Start;

    private static CollectorStatus Inspect()
    {
        // Both the MSI and the standalone installer register the capture options with Windows.
        using var key = Registry.LocalMachine.OpenSubKey(@$"SYSTEM\CurrentControlSet\Services\{ServiceName}");
        var state = CollectorState.Absent;
        if (key?.GetValue("ImagePath") is string command)
        {
            using var service = new ServiceController(ServiceName);
            try
            {
                switch (service.Status)
                {
                    case ServiceControllerStatus.Running: return new(CollectorState.Running, command);
                    case ServiceControllerStatus.StartPending: return new(CollectorState.Starting);
                    case ServiceControllerStatus.Stopped: state = CollectorState.Stopped; break;
                    default: return new(CollectorState.Stopping);
                }
            }
            catch (InvalidOperationException error) when
                (error.InnerException is Win32Exception { NativeErrorCode: ServiceNotInstalled }) { }
        }

        // A separate console capture also owns the local capture sources.
        var processes = Process.GetProcessesByName(CollectorLauncher.ProcessName);
        foreach (var process in processes)
            process.Dispose();
        return new(processes.Length > 0 ? CollectorState.Standalone : state);
    }

    private static void Start()
    {
        // Use delegated service permissions when available. Elevate only the fixed start command on denial.
        using var service = new ServiceController(ServiceName);
        try { service.Start(); }
        catch (InvalidOperationException error) when
            (error.InnerException is Win32Exception { NativeErrorCode: AlreadyRunning }) { }
        catch (InvalidOperationException error) when
            (error.InnerException is Win32Exception { NativeErrorCode: AccessDenied })
        {
            using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"),
                "start " + ServiceName)
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException("Windows could not start the service.");
            if (!process.WaitForExit(30000))
                throw new System.TimeoutException("Windows did not respond to the start request.");
            if (process.ExitCode is not (0 or AlreadyRunning))
                throw new Win32Exception(process.ExitCode);
        }
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint CommandLineToArgvW(string commandLine, out int count);

    public string Journal()
    {
        // Windows quoting applies to the executable, option names, and paths in a registered service command.
        if (string.IsNullOrWhiteSpace(CommandLine))
            throw new InvalidDataException("The service command is unavailable.");
        var arguments = CommandLineToArgvW(CommandLine, out var count);
        if (arguments == 0)
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            string Argument(int index) => Marshal.PtrToStringUni(Marshal.ReadIntPtr(arguments, index * nint.Size))!;
            if (count < 2 || Argument(1) != "--service")
                throw new InvalidDataException("The service command does not specify a Cipherazzi collector.");

            // The collector expands --config in place, so the last database setting wins.
            string? journal = null, config = null;
            for (var index = 2; index < count; ++index)
            {
                var option = Argument(index);
                if (option is not ("--db" or "--config"))
                    continue;
                if (++index == count || Argument(index).Length == 0)
                    throw new InvalidDataException($"Missing service path for {option}.");
                var path = Path.GetFullPath(Argument(index), Environment.SystemDirectory);
                if (option == "--config")
                    config = path;
                else
                {
                    journal = path;
                    config = null;
                }
            }
            if (config is not null)
            {
                using var file = File.OpenRead(config);
                if (file.Length > DatabaseSource.MaximumConfigBytes)
                    throw new InvalidDataException("The collector configuration exceeds 256 KiB.");
                using var document = JsonDocument.Parse(file, new() { MaxDepth = 4, AllowDuplicateProperties = false });
                if (document.RootElement.TryGetProperty("db", out var db) && db.ValueKind != JsonValueKind.False)
                {
                    if (db.ValueKind == JsonValueKind.Array)
                    {
                        if (db.GetArrayLength() == 0)
                            return journal ?? DefaultJournal;
                        db = db[db.GetArrayLength() - 1];
                    }
                    if (db.ValueKind is not (JsonValueKind.String or JsonValueKind.Number) || db.ToString().Length == 0)
                        throw new InvalidDataException("The collector configuration has an invalid journal path.");
                    journal = Path.GetFullPath(db.ToString(), Path.GetDirectoryName(config)!);
                }
            }
            return journal ?? DefaultJournal;
        }
        finally { Marshal.FreeHGlobal(arguments); }
    }
}

// Shell elevation cannot redirect stderr. Keep the final diagnostic available after the console closes.
internal sealed class CollectorRun : IDisposable
{
    private const int ReportBytes = 4096;
    private readonly MemoryMappedFile report;
    public Process Process { get; }

    public CollectorRun(ProcessStartInfo start)
    {
        var token = Guid.NewGuid().ToString("N");
        start.ArgumentList.Add("--viewer-report");
        start.ArgumentList.Add(token);
        report = MemoryMappedFile.CreateNew(@"Local\Cipherazzi-Report-" + token, ReportBytes);
        try { Process = Process.Start(start) ?? throw new InvalidOperationException("The collector did not start."); }
        catch { report.Dispose(); throw; }
    }

    public string Failure()
    {
        using var view = report.CreateViewAccessor(0, ReportBytes, MemoryMappedFileAccess.Read);
        var bytes = new byte[ReportBytes];
        view.ReadArray(0, bytes, 0, bytes.Length);
        var detail = Encoding.UTF8.GetString(bytes).TrimEnd('\0');
        return detail.Length == 0 ? $"The collector stopped with exit code {Process.ExitCode}." :
            "Collector stopped. " + detail;
    }

    public void Dispose()
    {
        Process.Dispose();
        report.Dispose();
    }
}

// Finds and starts the collector in its own console, where Ctrl+C or closing the window stops it cleanly.
internal static class CollectorLauncher
{
    internal const string ProcessName = "Cipherazzi.Collector";
    private const int Cancelled = 1223;

    // Waiting on an elevated collector's event must not request permission to change it.
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeWaitHandle OpenEvent(uint desiredAccess, bool inheritHandle, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint milliseconds);

    public static bool Elevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    // Use the paired Collector or the standalone service installation.
    public static string? Locate()
    {
        return new[] { AppContext.BaseDirectory, Environment.SystemDirectory }
            .Select(directory => Path.Combine(directory, ProcessName + ".exe")).FirstOrDefault(File.Exists);
    }

    // Check the same SQLite identifiers as the writer without creating or upgrading a journal.
    internal static long? JournalVersion(string path)
    {
        if (Directory.Exists(path))
            throw new InvalidDataException("Choose a journal file, not a folder.");
        if (!File.Exists(path))
            return null;
        using var connection = DatabaseSource.Sqlite(path).CreateConnection();
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA application_id";
        var application = Convert.ToInt64(command.ExecuteScalar());
        if (application == 0)
        {
            command.CommandText = "SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1";
            if (command.ExecuteScalar() is null)
                return null;
        }
        if (application != DatabaseSource.CollectorApplicationId)
            throw new InvalidDataException("Choose a new file or an existing Cipherazzi journal.");
        command.CommandText = "PRAGMA user_version";
        return Convert.ToInt64(command.ExecuteScalar());
    }

    // The user cancelling elevation throws a Win32Exception with Cancelled as its native error.
    public static CollectorRun Start(CollectorOptions options, string collector, bool visible = true)
    {
        if (options.Validate() is { } problem)
            throw new ArgumentException(problem);

        // Keep the packaged executable open without write or delete sharing through the elevation prompt.
        using var image = File.OpenRead(collector);
        var expected = typeof(CollectorLauncher).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(item => item.Key == "CollectorSha256")?.Value;
        if (expected is not null && !string.Equals(Path.GetDirectoryName(image.Name), Environment.SystemDirectory,
            StringComparison.OrdinalIgnoreCase) && Convert.ToHexString(SHA256.HashData(image)) != expected)
            throw new InvalidDataException("Use the Collector packaged with this Viewer.");

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(options.Journal))!);
        var start = new ProcessStartInfo(collector)
        {
            UseShellExecute = true,
            WorkingDirectory = Path.GetDirectoryName(collector)!,
            WindowStyle = visible ? ProcessWindowStyle.Normal : ProcessWindowStyle.Hidden
        };
        foreach (var argument in options.Arguments())
            start.ArgumentList.Add(argument);
        if (options.NeedsElevation && !Elevated())
            start.Verb = "runas";
        return new CollectorRun(start);
    }

    public static bool WasCancelled(Win32Exception error) => error.NativeErrorCode == Cancelled;

    public static async Task WaitForCaptureAsync(CollectorOptions options, Process collector,
        CancellationToken cancellation = default)
    {
        const uint SynchronizeAccess = 0x00100000;
        const int ErrorFileNotFound = 2;
        const int ReadyTimeoutSeconds = 30;
        const int ReadyPollMilliseconds = 100;

        var deadline = DateTime.UtcNow.AddSeconds(ReadyTimeoutSeconds);
        while (!collector.HasExited && DateTime.UtcNow < deadline)
        {
            cancellation.ThrowIfCancellationRequested();
            using var ready = OpenEvent(SynchronizeAccess, false, $"Local\\Cipherazzi-Ready-{collector.Id}");
            if (ready.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                if (error != ErrorFileNotFound)
                    throw new Win32Exception(error);
            }
            else if (WaitForSingleObject(ready, 0) == 0)
            {
                if (options.TargetApp.Length == 0)
                    return;
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(options.KeyLog))!);
                var start = new ProcessStartInfo(options.TargetApp)
                {
                    UseShellExecute = false,
                    WorkingDirectory = Path.GetDirectoryName(options.TargetApp)!
                };
                start.Environment["SSLKEYLOGFILE"] = Path.GetFullPath(options.KeyLog);
                using var target = Process.Start(start) ?? throw new InvalidOperationException(
                    "The target application did not start.");
                return;
            }
            await Task.Delay(ReadyPollMilliseconds, cancellation);
        }

        // Short replays may finish before the Viewer first observes the event.
        if (collector.HasExited && collector.ExitCode == 0 && options.TargetApp.Length == 0)
            return;
        throw new InvalidOperationException(collector.HasExited ?
            $"The collector exited with code {collector.ExitCode}." :
            "The collector did not become ready in time.");
    }
}

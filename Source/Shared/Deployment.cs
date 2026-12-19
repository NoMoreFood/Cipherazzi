using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Cipherazzi.Deployment;

internal static class Deployment
{
    internal const uint ServiceWin32OwnProcess = 0x10;
    internal const uint ServiceControlStop = 1;
    private const uint ServiceControlInterrogate = 4;
    private const uint ServiceControlShutdown = 5;
    private const uint ServiceStopped = 1;
    private const uint ServiceStartPending = 2;
    private const uint ServiceStopPending = 3;
    private const uint ServiceRunning = 4;
    private const uint ServiceAcceptStop = 1;
    private const uint ServiceAcceptShutdown = 4;
    private const uint ServiceWaitHintMilliseconds = 30000;
    private const uint ErrorCallNotImplemented = 120;
    private const uint ErrorServiceSpecificError = 1066;
    private const int MaximumConfigJsonDepth = 4;
    private const long MaximumServiceLogBytes = 1024 * 1024;

    public static string[] Configuration(string[] arguments)
    {
        var result = new List<string>();
        var loaded = false;
        for (var index = 0; index < arguments.Length; index++)
        {
            if (arguments[index] != "--config")
            {
                result.Add(arguments[index]);
                continue;
            }
            if (loaded || ++index == arguments.Length)
                throw new ArgumentException("Supply one configuration file.");
            loaded = true;
            var path = Path.GetFullPath(arguments[index]);
            using var input = File.OpenRead(path);
            if (input.Length > Cipherazzi.Data.DatabaseSource.MaximumConfigBytes)
                throw new InvalidDataException("Configuration exceeds 256 KiB.");
            using var document = JsonDocument.Parse(input, new() { MaxDepth = MaximumConfigJsonDepth });
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Configuration must be a JSON object of command options.");
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (!names.Add(property.Name) || property.Name.Length == 0 ||
                    property.Name.Any(value => !char.IsAsciiLetterOrDigit(value) && value != '-') ||
                    property.Name is "config" or "service" or "help" or "unregister" or "discard-pending" or
                        "register-event-source" or
                        "protect-connection" or "local-system" or "credential-service")
                    throw new InvalidDataException("Configuration contains an invalid or duplicate option.");
                if (property.Value.ValueKind == JsonValueKind.False)
                    continue;
                result.Add("--" + property.Name);
                if (property.Value.ValueKind == JsonValueKind.True)
                    continue;
                if (property.Value.ValueKind is not (JsonValueKind.String or JsonValueKind.Number))
                    throw new InvalidDataException("Configuration values must be strings, numbers, or booleans.");
                var value = property.Value.ToString();
                if (property.Name is "source" or "syslog-ca" or "event-message-file" or "connection-file" or "policies")
                    value = Path.GetFullPath(value, Path.GetDirectoryName(path)!);
                result.Add(value);
            }
        }
        return result.ToArray();
    }

    // Register with SCM before reading configuration or opening a destination.
    public static int Run(string name, string[] arguments, Func<string[], CancellationToken, int> work,
        bool logService = true)
    {
        var service = arguments.Contains("--service");
        arguments = arguments.Where(value => value != "--service").ToArray();
        if (!service)
        {
            try { return work(Configuration(arguments), CancellationToken.None); }
            catch (Exception error) { Console.Error.WriteLine(error.Message); return 1; }
        }
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("Windows services require Windows.");
            return 1;
        }
        using var shutdown = new CancellationTokenSource();
        var gate = new object();
        var status = new ServiceStatus
        {
            Type = ServiceWin32OwnProcess,
            State = ServiceStartPending,
            WaitHint = ServiceWaitHintMilliseconds
        };
        nint handle = 0;
        var exit = 0;
        void State(uint value)
        {
            lock (gate)
            {
                if (status.State == ServiceStopped && value != ServiceStopped)
                    return;
                if (status.State == ServiceStopPending && value == ServiceRunning)
                    return;
                status.State = value;
                status.Accepted = value == ServiceRunning ? ServiceAcceptStop | ServiceAcceptShutdown : 0;
                status.WaitHint = value is ServiceStartPending or ServiceStopPending ? ServiceWaitHintMilliseconds : 0;
                status.Checkpoint = value is ServiceStartPending or ServiceStopPending ? status.Checkpoint + 1 : 0;
                status.Win32Exit = value == ServiceStopped && exit != 0 ? ErrorServiceSpecificError : 0;
                status.ServiceExit = (uint)exit;
                if (handle != 0)
                    SetServiceStatus(handle, ref status);
            }
        }
        Handler control = (code, _, _, _) =>
        {
            if (code is ServiceControlStop or ServiceControlShutdown)
            {
                State(ServiceStopPending);
                shutdown.Cancel();
                return 0;
            }
            lock (gate)
                SetServiceStatus(handle, ref status);
            return code == ServiceControlInterrogate ? 0U : ErrorCallNotImplemented;
        };
        ServiceMain main = (_, _) =>
        {
            handle = RegisterServiceCtrlHandlerEx(name, control, 0);
            if (handle == 0)
            {
                exit = 1;
                return;
            }
            State(ServiceStartPending);
            try
            {
                var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "Cipherazzi");
                if (logService)
                    Directory.CreateDirectory(directory);
                var path = Path.Combine(directory, name + ".log");
                using TextWriter log = logService ? new ServiceLog(path) : TextWriter.Null;
                var output = Console.Out;
                var error = Console.Error;
                Console.SetOut(TextWriter.Synchronized(log));
                Console.SetError(Console.Out);
                try
                {
                    Console.WriteLine($"{DateTimeOffset.UtcNow:u} Starting {name}.");
                    var options = Configuration(arguments);
                    shutdown.Token.ThrowIfCancellationRequested();
                    if (options.Any(value => value is "--once" or "--duration" or "--help" or "-h" or
                        "--unregister" or "--register-event-source"))
                        throw new ArgumentException("Service mode requires continuous operation.");
                    State(ServiceRunning);
                    exit = work(options, shutdown.Token);
                    Console.WriteLine($"{DateTimeOffset.UtcNow:u} Stopped {name}; result {exit}.");
                }
                catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { exit = 0; }
                catch (Exception exception)
                {
                    exit = 1;
                    Console.Error.WriteLine(exception.Message);
                }
                finally
                {
                    Console.SetOut(output);
                    Console.SetError(error);
                }
            }
            catch (Exception) { exit = 1; }
            State(ServiceStopped);
        };
        var table = new[] { new ServiceEntry { Name = name, Main = main }, new ServiceEntry() };
        if (!StartServiceCtrlDispatcher(table))
        {
            Console.Error.WriteLine(new Win32Exception(Marshal.GetLastWin32Error(),
                "Service mode must be started by Windows Services.").Message);
            return 1;
        }
        GC.KeepAlive(main);
        GC.KeepAlive(control);
        return exit;
    }

    // The relay's credential provisioning shares these Service Control Manager declarations.
    [StructLayout(LayoutKind.Sequential)]
    internal struct ServiceStatus
    {
        public uint Type, State, Accepted, Win32Exit, ServiceExit, Checkpoint, WaitHint;
    }

    internal sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    private sealed class ServiceLog(string path) : TextWriter
    {
        private StreamWriter output = new(path, append: true) { AutoFlush = true };
        public override Encoding Encoding => Encoding.UTF8;
        public override void WriteLine(string? value)
        {
            // Bound operational logs while keeping the journal's durable acknowledgements independent.
            if (output.BaseStream.Length >= MaximumServiceLogBytes)
            {
                output.Dispose();
                output = new(path, append: false) { AutoFlush = true };
            }
            output.WriteLine(value);
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing)
                output.Dispose();
            base.Dispose(disposing);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceEntry
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? Name;
        public ServiceMain? Main;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ServiceMain(uint count, nint arguments);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint Handler(uint code, uint type, nint data, nint context);

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern ServiceHandle OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(nint service);

    [DllImport("advapi32.dll", EntryPoint = "StartServiceCtrlDispatcherW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcher([In] ServiceEntry[] table);
    [DllImport("advapi32.dll", EntryPoint = "RegisterServiceCtrlHandlerExW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern nint RegisterServiceCtrlHandlerEx(string name, Handler handler, nint context);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(nint handle, ref ServiceStatus status);
}

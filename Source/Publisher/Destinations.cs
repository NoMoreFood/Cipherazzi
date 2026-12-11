using System.ComponentModel;
using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Cipherazzi.Publisher;

internal interface IEventDestination : IDisposable
{
    string Identity { get; }
    Task WriteAsync(PublishedEvent value, CancellationToken cancellation);
    void Reset();
}

internal sealed class SyslogDestination : IEventDestination
{
    private readonly Options options;
    private readonly Uri address;
    private const int DefaultSyslogTlsPort = 6514;
    private const int DefaultSyslogTcpPort = 514;
    private const long MaximumCaFileBytes = 1024 * 1024;
    private const int MaximumCaRoots = 16;
    private const int MaximumSyslogHostLength = 255;
    private const int SyslogFacilityMultiplier = 8;
    private const long TicksPerMicrosecond = 10;
    private static readonly TimeSpan WriteTimeout = TimeSpan.FromSeconds(5);

    private readonly int port;
    private readonly X509Certificate2Collection roots = [];
    private readonly X509Certificate2? clientCertificate;
    private TcpClient? client;
    private Stream? stream;
    public string Identity => $"syslog|{address.Scheme}|{address.IdnHost.ToLowerInvariant()}|{port}";

    public SyslogDestination(Options settings)
    {
        options = settings;
        address = settings.Syslog!;
        port = address.Port < 0 ? address.Scheme == "tls" ? DefaultSyslogTlsPort : DefaultSyslogTcpPort : address.Port;
        if (settings.CertificateAuthority is { } file)
        {
            if (new FileInfo(file).Length > MaximumCaFileBytes)
                throw new ArgumentException("The syslog CA file exceeds 1 MiB.");
            if (File.ReadAllText(file).Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
                roots.ImportFromPemFile(file);
            else
                roots.Add(X509CertificateLoader.LoadCertificateFromFile(file));
            if (roots.Count is 0 or > MaximumCaRoots)
                throw new ArgumentException("Supply between one and sixteen public CA certificates.");
        }
        if (settings.ClientCertificate is { } thumbprint)
        {
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var certificate in store.Certificates)
            {
                if (clientCertificate is null &&
                    (certificate.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase) ||
                     certificate.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256)
                        .Equals(thumbprint, StringComparison.OrdinalIgnoreCase)))
                    clientCertificate = certificate;
                else
                    certificate.Dispose();
            }
            if (clientCertificate is null || !clientCertificate.HasPrivateKey)
                throw new ArgumentException("The TLS client certificate and accessible private key were not found.");
        }
    }

    public async Task WriteAsync(PublishedEvent value, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(WriteTimeout);
        try
        {
            if (stream is null)
            {
                client = new TcpClient { NoDelay = true };
                await client.ConnectAsync(address.IdnHost, port, timeout.Token);
                stream = client.GetStream();
                if (address.Scheme == "tls")
                {
                    // Preserve certificate and hostname validation with connection-local custom trust roots.
                    var tls = new SslStream(stream, false);
                    stream = tls;
                    var authentication = new SslClientAuthenticationOptions
                    {
                        TargetHost = address.IdnHost,
                        AllowRenegotiation = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.Online
                    };
                    if (roots.Count > 0)
                    {
                        authentication.CertificateChainPolicy = new X509ChainPolicy
                        {
                            TrustMode = X509ChainTrustMode.CustomRootTrust,
                            RevocationMode = X509RevocationMode.Online
                        };
                        authentication.CertificateChainPolicy.CustomTrustStore.AddRange(roots);
                    }
                    if (clientCertificate is not null)
                        authentication.ClientCertificates = new X509CertificateCollection { clientCertificate };
                    await tls.AuthenticateAsClientAsync(authentication, timeout.Token);
                }
            }
            var time = value.Timestamp is > 0 and <= Cipherazzi.Data.DatabaseSource.MaximumTimeUs ?
                DateTimeOffset.UnixEpoch.AddTicks(value.Timestamp * TicksPerMicrosecond).ToString(
                    "yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture) : "-";
            var host = new string(value.Computer.Take(MaximumSyslogHostLength).Select(character =>
                character is >= '!' and <= '~' ? character : '_').ToArray());
            if (host.Length == 0)
                host = "-";

            // Count UTF-8 bytes so Unicode and embedded newlines cannot break message framing.
            var kind = value.EventKind switch
            {
                Journal.KindConnection => "CONNECTION",
                Journal.KindEndpoint => "ENDPOINT",
                Journal.KindPolicy => "POLICY",
                _ => "HEALTH"
            };
            var message = Encoding.UTF8.GetBytes(
                $"<{options.Facility * SyslogFacilityMultiplier + value.Severity}>1 {time} {host} " +
                $"Cipherazzi {Environment.ProcessId} {kind} - {value.Json}");
            var prefix = Encoding.ASCII.GetBytes(message.Length.ToString(CultureInfo.InvariantCulture) + " ");
            await stream.WriteAsync(prefix, timeout.Token);
            await stream.WriteAsync(message, timeout.Token);
        }
        catch
        {
            Reset();
            throw;
        }
    }

    public void Reset()
    {
        stream?.Dispose();
        client?.Dispose();
        stream = null;
        client = null;
    }

    public void Dispose()
    {
        // Finish the last frame before a one-shot publisher exits. Bound the wait for the receiver to close.
        if (client is not null && stream is not null)
        {
            using var timeout = new CancellationTokenSource(WriteTimeout);
            try
            {
                if (stream is SslStream tls)
                    tls.ShutdownAsync().WaitAsync(timeout.Token).GetAwaiter().GetResult();
                client.Client.Shutdown(SocketShutdown.Send);
                stream.ReadAsync(new byte[1], timeout.Token).AsTask().GetAwaiter().GetResult();
            }
            catch (Exception error) when (error is IOException or SocketException or OperationCanceledException
                or AuthenticationException)
            {
                // The receiver can close first or leave the send-only connection open.
            }
        }
        Reset();
        foreach (var certificate in roots)
            certificate.Dispose();
        clientCertificate?.Dispose();
    }
}

internal sealed class WindowsDestination(string source) : IEventDestination
{
    private const uint LoadLibraryAsDatafile = 0x02;
    private const uint LoadLibraryAsImageResource = 0x20;
    private const uint FormatMessageIgnoreInserts = 0x200;
    private const uint FormatMessageFromHModule = 0x800;
    private const int FormatMessageBufferChars = 256;
    private const uint EventIdBase = 1000;
    private const uint FirstEventId = EventIdBase + Journal.KindConnection;
    private const uint LastEventId = EventIdBase + Journal.KindPolicy;
    private const int EventTypesSupportedAll = 7; // Error | Warning | Information
    private const ushort EventLogWarningType = 2;
    private const ushort EventLogInformationType = 4;

    private EventHandle? handle;
    public string Identity => "windows|Application|" + source.ToLowerInvariant();
    private static string SourceKey(string name) =>
        @"SYSTEM\CurrentControlSet\Services\EventLog\Application\" + name;

    private sealed class EventHandle() : SafeHandleZeroOrMinusOneIsInvalid(true)
    {
        protected override bool ReleaseHandle() => DeregisterEventSource(handle);
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern EventHandle RegisterEventSource(string? server, string source);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeregisterEventSource(IntPtr handle);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReportEvent(EventHandle handle, ushort type, ushort category, uint id,
        IntPtr sid, ushort count, uint bytes,
        [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] values, IntPtr data);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);
    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint FormatMessage(uint flags, IntPtr source, uint id, uint language,
        StringBuilder text, uint size, IntPtr arguments);

    public static void Register(string name, string messageFile)
    {
        // Validate the resource before registering a persistent, administrator-owned event source.
        messageFile = Path.GetFullPath(messageFile);
        var module = LoadLibraryEx(messageFile, IntPtr.Zero, LoadLibraryAsDatafile | LoadLibraryAsImageResource);
        if (module == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Open the event message resource");
        try
        {
            for (var id = FirstEventId; id <= LastEventId; id++)
                if (FormatMessage(FormatMessageFromHModule | FormatMessageIgnoreInserts, module, id, 0,
                    new StringBuilder(FormatMessageBufferChars), FormatMessageBufferChars, IntPtr.Zero) == 0)
                    throw new ArgumentException("Use a collector binary containing the Cipherazzi event messages.");
        }
        finally { FreeLibrary(module); }
        using var existing = Registry.LocalMachine.OpenSubKey(SourceKey(name));
        if (existing is not null && !string.Equals(
            Environment.ExpandEnvironmentVariables(existing.GetValue("EventMessageFile")?.ToString() ?? ""),
            messageFile, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The event source is registered to a different message file.");
        using var key = Registry.LocalMachine.CreateSubKey(SourceKey(name), true);
        key.SetValue("EventMessageFile", messageFile, RegistryValueKind.ExpandString);
        key.SetValue("TypesSupported", EventTypesSupportedAll, RegistryValueKind.DWord);
    }

    public Task WriteAsync(PublishedEvent value, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (handle is null)
        {
            using var registration = Registry.LocalMachine.OpenSubKey(SourceKey(source));
            if (registration?.GetValue("EventMessageFile") is not string)
                throw new InvalidOperationException("Register the Windows event source before publishing.");
            handle = RegisterEventSource(null, source);
            if (handle.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Open the Windows event source");
        }
        if (!ReportEvent(handle, value.Severity <= Journal.SeverityWarning ?
            EventLogWarningType : EventLogInformationType, 0,
            EventIdBase + (uint)value.EventKind, IntPtr.Zero, 1, 0, [value.Json], IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Publish the Windows event");
        return Task.CompletedTask;
    }

    public void Reset()
    {
        handle?.Dispose();
        handle = null;
    }
    public void Dispose() => Reset();
}

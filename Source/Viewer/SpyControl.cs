using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Cipherazzi.Viewer;

internal sealed record SpyStatus(string Journal, ulong Revision, bool Service, bool EndpointOnly, bool Http,
    bool Passive, bool Credentials, uint LdapPid, bool ProxyAvailable, string? Error)
{
    public string RunId { get; init; } = "";

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WaitNamedPipe(string name, uint milliseconds);

    // Recheck the selected journal before each command. A copied journal or a restarted collector is read-only.
    public static async Task<SpyStatus?> RequestAsync(DatabaseSource source, CancellationToken cancellation,
        SpyStatus? previous = null, string action = "Status", uint pid = 0)
    {
        if (source.Provider != DatabaseProvider.Sqlite)
            return null;
        string? run;
        using (var connection = await source.OpenConnectionAsync(cancellation))
        using (var command = connection.CreateCommand())
        {
            source.Validate(connection, cancellation);
            command.CommandTimeout = source.QuickTimeoutSeconds;
            command.CommandText = """
                SELECT id,status,stopped_us,updated_us FROM capture_sessions ORDER BY started_us DESC LIMIT 1
                """;
            using var reader = await command.ExecuteReaderAsync(cancellation);
            if (!await reader.ReadAsync(cancellation) || reader.GetString(1) != "running" || !reader.IsDBNull(2) ||
                previous is null && reader.GetInt64(3) < DatabaseSource.UtcNowUs -
                    Database.HeartbeatStaleMilliseconds * DatabaseSource.MicrosecondsPerMillisecond)
                return null;
            run = reader.GetString(0);
        }
        if (run is not { Length: > 0 and <= 48 } || run.Any(c => !char.IsAsciiDigit(c) && c != '-') ||
            run.Split('-') is not [_, var process, _] || !uint.TryParse(process, out var expected) ||
            previous is not null && previous.RunId != run)
            return null;

        // A fresh copy may still have a recent heartbeat. Only wait for busy collectors, never missing pipes.
        var name = "Cipherazzi.Spy." + run;
        const int FileNotFound = 2;
        if (previous is null && !WaitNamedPipe(@"\\.\pipe\" + name, 1) && Marshal.GetLastWin32Error() == FileNotFound)
            return null;

        // Never allow a pipe server selected by journal content to impersonate the Viewer.
        using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(previous is null ? 3 : 30));
        await pipe.ConnectAsync(previous is null ? 1500 : 5000, timeout.Token);
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var actual) || expected != actual)
            return null;

        // The journal supplies the PID. Independently verify ownership before trusting another process.
        if (actual != Environment.ProcessId &&
            (pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
             !owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) &&
             !owner.IsWellKnown(WellKnownSidType.LocalSystemSid)))
            return null;
        pipe.ReadMode = PipeTransmissionMode.Message;
        var request = JsonSerializer.SerializeToUtf8Bytes(
            new { Action = action, Revision = previous?.Revision, Pid = pid });
        await pipe.WriteAsync(request, timeout.Token);
        var reply = new byte[16384];
        var length = await pipe.ReadAsync(reply, timeout.Token);
        if (length == 0 || !pipe.IsMessageComplete ||
            JsonSerializer.Deserialize<SpyStatus>(reply.AsSpan(0, length)) is not { } status)
            throw new InvalidDataException("The collector returned an incomplete response.");
        if (status.Error is { } problem)
            throw new InvalidOperationException(problem);
        return string.Equals(status.Journal, source.FilePath, StringComparison.OrdinalIgnoreCase)
            ? status with { RunId = run } : null;
    }
}

internal sealed class LdapPidInput : NumericUpDown
{
    public LdapPidInput()
    {
        AutoSize = true;
        Anchor = AnchorStyles.Left;
        Maximum = uint.MaxValue;
        AccessibleName = "LDAP Spy PID";
    }

    // The editor can contain a new PID before focus leaves and commits Value.
    public uint Pid => uint.TryParse(Text, out var pid) ? pid : 0;

    public void ClearPid()
    {
        Value = 0;
        Text = "0";
    }
}

internal sealed partial class MainForm
{
    private readonly TableLayoutPanel spyControls = new()
    {
        AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Anchor = AnchorStyles.Left,
        ColumnCount = 4, Margin = Padding.Empty, Visible = false, AccessibleName = "Live Spy Controls"
    };
    private readonly Label spyStatus = new()
    {
        AutoSize = true, Anchor = AnchorStyles.Left, UseMnemonic = false, AccessibleName = "Live Spy Status"
    };
    private readonly LdapPidInput spyPid = new();
    private readonly Label spyPidLabel = new() { Text = "&PID", AutoSize = true, Anchor = AnchorStyles.Left };
    private readonly CommandButton spyToggle = new() { AutoSize = true, Name = "SpyToggle" };
    private SpyStatus? spy;
    private int spyRequest;
    private bool changingSpy;

    private void ConfigureSpyControls()
    {
        spyControls.Controls.Add(spyStatus, 0, 0);
        spyControls.Controls.Add(spyPidLabel, 1, 0);
        spyControls.Controls.Add(spyPid, 2, 0);
        spyControls.Controls.Add(spyToggle, 3, 0);
        hints.SetHints((spyPid, "Enter the PID of a running Windows LDAP client from Task Manager."),
            (spyPidLabel, "Trace LDAP operations from one local process."),
            (spyStatus, "Changes last only for this collector run. Closing the Viewer leaves collection running."));
        spyPid.TextChanged += (_, _) =>
        {
            if (spyPid.Visible)
                spyToggle.Enabled = spyPid.Pid > 0;
        };
        spyToggle.Click += async (_, _) => await TrackAsync(ChangeSpyAsync());
    }

    private void ShowSpy(SpyStatus? current, string message = "")
    {
        spy = current;
        var ldap = LdapSpyScope;
        var enabled = current is not null && (ldap ? current.LdapPid != 0 : current.Http);
        var enterPid = current is not null && ldap && !enabled;
        spyControls.SuspendLayout();
        spyStatus.Visible = !enterPid;
        spyPidLabel.Visible = spyPid.Visible = enterPid;
        spyToggle.Visible = current is not null;
        if (current is not null)
        {
            var mode = current.Service ? "Service" : "Standalone";
            var detail = ldap ? $"PID {current.LdapPid}" :
                (current.Passive ? "Key Log" : "Proxy") + (enabled ? " · On" : " · Off");
            spyStatus.Text = $"{mode} · {detail}";
            spyToggle.Text = (enabled ? "Dis&able " : "En&able ") + (ldap ? "LDAP Spy" : "HTTP Spy");
            spyToggle.Enabled = !ldap || enabled || spyPid.Pid > 0;
            var hint = ldap ? "Trace operations from the selected LDAP client." :
                current.Passive ? "Use the collector's configured key log for new connections." :
                "Use the local HTTPS proxy. Stopping it closes connections through the proxy.";
            hints.SetHints((spyToggle, $"{mode} collector. {hint}"));
        }
        else
            spyStatus.Text = message;
        spyControls.Visible = current is not null || message.Length > 0;
        spyControls.ResumeLayout(true);
    }

    private async Task CheckSpyAsync(bool reset = false)
    {
        if (reset)
        {
            ++spyRequest;
            ShowSpy(null);
            spyPid.ClearPid();
        }
        if (closing || changingSpy || source is not { Provider: DatabaseProvider.Sqlite } selected ||
            !LdapSpyScope && ActiveView is not HttpSpyView)
            return;

        // The collector can exit or lose its LDAP target even while the Viewer has paused database updates.
        var request = ++spyRequest;
        SpyStatus? current = null;
        var message = "";
        try { current = await Task.Run(() => SpyStatus.RequestAsync(selected, lifetime.Token)); }
        catch (UnauthorizedAccessException) { message = "Run Viewer as administrator to control tracing."; }
        catch (Exception) { /* Offline journals remain available for browsing. */ }
        if (closing || request != spyRequest)
            return;
        if (!LdapSpyScope && current is { } state &&
            (state.EndpointOnly || !state.Http && !state.Passive && !state.ProxyAvailable))
        {
            current = null;
            message = state.EndpointOnly ? "HTTP Spy requires packet capture." : "HTTP Spy needs CipherazziLoopback.";
        }
        if (spy is not null && spy.RunId != current?.RunId)
            spyPid.ClearPid();
        if (current != spy || current is null && spyStatus.Text != message)
            ShowSpy(current, message);
    }

    private async Task ChangeSpyAsync()
    {
        if (changingSpy || spy is not { } current || source is not { } selected)
            return;
        var ldap = LdapSpyScope;
        var enable = ldap ? current.LdapPid == 0 : !current.Http;
        var pid = ldap && enable ? spyPid.Pid : 0U;
        var action = (enable ? "Enable" : "Disable") + (ldap ? "Ldap" : "Http");
        changingSpy = true;
        var request = ++spyRequest;
        try
        {
            // Explain the machine-wide effect before enabling the proxy from a running capture.
            if (!ldap && enable)
            {
                var warning = current.Passive ? "The collector will use its configured TLS key log." :
                    "The collector will install a temporary trusted root certificate and route new matching HTTPS " +
                    "connections through a local proxy. Some applications may lose connectivity.";
                warning += "\n\nDecoded headers and bodies can contain sensitive data.";
                if (current.Credentials)
                    warning += " The collector is configured to keep credential headers.";
                var choice = MessageBox.Show(this, warning + "\n\nEnable HTTP Spy for this run?", "Enable HTTP Spy",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                if (choice != DialogResult.Yes)
                    return;
            }
            if (closing || request != spyRequest)
                return;
            ShowSpy(null, enable ? "Enabling Tracing…" : "Disabling Tracing…");
            var changed = await Task.Run(() => SpyStatus.RequestAsync(selected, lifetime.Token, current, action, pid));
            if (closing || request != spyRequest)
                return;
            if (changed is null)
                throw new InvalidOperationException("The connected collector has changed or stopped.");
            if (ldap)
                spyPid.ClearPid();
            ShowSpy(changed);
            await RefreshActiveViewAsync(true);
        }
        catch (Exception error)
        {
            if (!closing && request == spyRequest)
                MessageBox.Show(this, error is OperationCanceledException ? "The collector did not respond in time." :
                    error.GetBaseException().Message, ldap ? "LDAP Spy" : "HTTP Spy", MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
        }
        finally
        {
            changingSpy = false;
            if (!closing && (request != spyRequest || spy is null))
                await CheckSpyAsync();
        }
    }
}

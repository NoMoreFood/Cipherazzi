using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Cipherazzi.Viewer;

internal sealed class CertificatesView : JournalView
{
    private readonly ChoiceBox filter = KeyChoice(CertificateInventory.Filters);
    private readonly ResultGrid grid = new()
    {
        Name = "CertificatesGrid",
        AccessibleName = "Unique Certificate Inventory"
    };
    private readonly ResultGrid uses = new()
    {
        Name = "CertificateUsesGrid",
        AccessibleName = "Certificate Observation Usage"
    };
    private readonly PropertyInspector details = new();
    private readonly CommandButton export = new()
    {
        Text = "&Export Certificate…",
        AutoSize = true,
        Enabled = false,
        Visible = false
    };
    private readonly CommandButton inspect = new()
    {
        Text = "&Windows Certificate Viewer…",
        AutoSize = true,
        Enabled = false,
        Visible = false
    };
    private readonly CommandButton previous = new() { Text = "&Previous", AutoSize = true, Enabled = false };
    private readonly CommandButton next = new() { Text = "&Next", AutoSize = true, Enabled = false };
    private readonly Label usageStatus = new() { AutoSize = true, Dock = DockStyle.Fill, UseMnemonic = false };
    private readonly PageNavigator<string> pages = new("");
    private bool applying;
    private string selectedKey = "";
    private List<CertificateRow> rows = [];
    protected override string ScopeKey => filter.Text;

    internal static void DisplayCertificate(byte[] der, IntPtr owner)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        X509Certificate2UI.DisplayCertificate(certificate, owner);
    }

    public CertificatesView(ViewerSettings settings) : base(settings)
    {
        filter.SelectedIndex = 0;
        filter.AccessibleName = "Certificate Inventory Filter";
        var tools = Toolbar();
        tools.Controls.Add(Choice("&Filter", filter,
            "Narrow matching certificates by expiration, public key type or reuse of the same public key."));
        Hints.SetHints(
            (export, "Save the selected public certificate in DER (.cer) or PEM (.pem) format."),
            (inspect, "Open the selected public certificate in Windows Certificate Viewer."));
        tools.Controls.Add(export);
        tools.Controls.Add(inspect);
        var root = ResultsLayout(3, contentRow: 1);
        root.Controls.Add(tools, 0, 0);
        foreach (var table in new[] { grid, uses })
            ResultGrid.Configure(table);
        foreach (var column in new[]
        {
            Column("Subject", "Subject", 300), Column("Issuer", "Issuer", 250), Column("Key", "Public Key", 160),
            Column("KeyClass", "Key Classification", 150), Column("Signature", "Certificate Signature", 200),
            Column("SignatureClass", "Signature Classification", 175), Column("Expires", "Expires", 185),
            Column("First", "First Observed", 185), Column("Last", "Last Observed", 185),
            Column("Observations", "Observations", 125, true), Column("Computers", "Computers", 110, true),
            Column("Applications", "Applications", 120, true), Column("Reuse", "SPKI Reuse", 110, true),
            Column("Sha256", "SHA-256", 420)
        })
            grid.Columns.Add(column);
        grid.Columns["Expires"]!.DisplayIndex = 1;
        foreach (var name in new[] { "SignatureClass", "First", "Last", "Computers", "Applications", "Reuse",
            "Sha256" })
            grid.Columns[name]!.Visible = false;
        foreach (var column in new[]
        {
            Column("Computer", "Computer", 145), Column("Client", "Client Application", 240),
            Column("Server", "Server Application", 240), Column("Peer", "Server Name / Address", 230),
            Column("Reporter", "Reporting Application", 240), Column("Evidence", "Evidence", 110),
            Column("Role", "Certificate Role", 135), Column("Position", "Chain Position", 135, true),
            Column("Observations", "Observations", 125, true), Column("First", "First Observed", 185),
            Column("Last", "Last Observed", 185)
        })
            uses.Columns.Add(column);
        uses.Columns["Position"]!.DefaultCellStyle.NullValue = EvidenceLabels.NotObserved;
        ConfigureColumns(grid);
        ConfigureColumns(uses);
        var split = UiLayout.Split(Orientation.Horizontal, new(1200, 600), 330);
        split.Panel1.Controls.Add(grid);
        var views = new WorkspaceTabs { Dock = DockStyle.Fill };
        var properties = new TabPage("Certificate Properties");
        properties.Controls.Add(details);
        views.TabPages.Add(properties);
        var usage = new TabPage("Observed Usage");
        var usageRoot = ResultsLayout(2, contentRow: 1);
        usageRoot.Controls.Add(usageStatus, 0, 0);
        usageRoot.Controls.Add(uses, 0, 1);
        usage.Controls.Add(usageRoot);
        views.TabPages.Add(usage);
        split.Panel2.Controls.Add(views);
        root.Controls.Add(split, 0, 1);
        root.Controls.Add(PageToolbar(previous, next), 0, 2);
        Controls.Add(root);
        grid.SetEmptyState("No Certificate Evidence Loaded", "Connect to a capture with observed public certificates.",
            "Connect…", Connect);
        uses.SetEmptyState("Select a Certificate", "Its observed usage will appear here.");
        details.Clear("Select a certificate to inspect metadata and observed usage.");
        filter.SelectedIndexChanged += (_, _) => { Reset(); RequestRefresh(); };
        filter.AutoFitItems();
        pages.BindButtons(previous, next, () => rows, row => row.Sha256, RequestRefresh);
        grid.CurrentCellChanged += async (_, _) => await TrackAsync(SelectionAsync());
        export.Click += async (_, _) => await TrackAsync(ExportAsync(false));
        inspect.Click += async (_, _) => await TrackAsync(ExportAsync(true));
        grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && e.ColumnIndex >= 0)
                inspect.PerformClick();
        };
        uses.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && uses.Rows[e.RowIndex].Tag is CertificateUse use)
                Filter(use.Peer);
        };
        var menu = new ContextMenuStrip();
        var copy = menu.Items.Add("Copy &Fingerprint");
        copy.Click += (_, _) => { if (Selected is { } row) Clipboard.SetText(row.Sha256); };
        menu.Opening += (_, e) => e.Cancel = Selected is null;
        grid.ContextMenuStrip = menu;
    }

    private CertificateRow? Selected => grid.CurrentRow?.Tag as CertificateRow;

    protected override Func<DbConnection, CancellationToken, object> PrepareRead(DatabaseSource source, Query query)
    {
        var selectedFilter = (string)filter.SelectedItem!;
        var after = pages.Cursor;
        var size = Settings.PageSize;
        return (connection, token) =>
            CertificateInventory.Read(source, query.Search, selectedFilter, after, token, size, connection);
    }

    protected override void ApplyResult(object result)
    {
        var inventory = (CertificatePage)result;
        var selected = Selected?.Sha256;
        selectedKey = "";
        applying = true;
        rows = inventory.Rows;
        grid.Rows.Clear();
        foreach (var row in rows)
        {
            var index = grid.Rows.Add(row.Subject.Length > 0 ? row.Subject : row.Sha256,
                row.Issuer, row.PublicKey, row.KeyClass, row.Signature,
                row.SignatureClass, CertificateInventory.At(row.NotAfterUs), CertificateInventory.At(row.FirstUs),
                CertificateInventory.At(row.LastUs), row.Observations,
                    row.Computers, row.Applications, row.KeyReuse, row.Sha256);
            grid.Rows[index].Tag = row;
            if (row.Sha256 == selected)
                grid.CurrentCell = FirstVisibleCell(grid.Rows[index]);
        }
        applying = false;
        pages.UpdateButtons(previous, next, inventory.HasMore);
        Status.Text = $"{rows.Count:N0} unique certificates · page {pages.PageNumber} · " +
            "Usage covers retained negotiations and endpoint reports.";
        grid.SetEmptyState("No Matching Certificates",
            "Clear the search and certificate filter. Encrypted handshakes may require endpoint certificate evidence.",
            "Clear Filters", () => { filter.SelectedIndex = 0; ClearFilters(); });
        _ = TrackAsync(SelectionAsync());
    }

    private async Task SelectionAsync()
    {
        if (applying)
            return;
        var row = Selected;
        export.Enabled = inspect.Enabled = row is not null;
        export.Visible = inspect.Visible = row is not null;
        if (row is null || Source is null)
        {
            CancelDetailLoad();
            selectedKey = "";
            uses.Rows.Clear();
            details.Clear("Select a certificate to inspect metadata and observed usage.");
            usageStatus.Text = "Select a certificate to inspect observed usage.";
            return;
        }
        var subject = row.Subject.Length > 0 ? row.Subject : row.Sha256;
        details.Show(row.Sha256, subject + (row.PublicKey.Length > 0 ? " · " + row.PublicKey : ""),
            row.Properties, summary:
            $"Expires: {CertificateInventory.At(row.NotAfterUs)}\n" +
            $"Public Key: {row.PublicKey} ({row.KeyClass}) · Certificate Signature: {row.Signature}\n" +
            $"{row.Observations:N0} observations · Endpoint trust is assessed separately");
        var key = string.Join('\0', row.Sha256, row.Observations, row.LastUs, row.Computers, row.Applications);
        if (selectedKey == key)
            return;
        selectedKey = key;
        var token = RestartDetailLoad();
        var source = Source;
        uses.Rows.Clear();
        usageStatus.Text = "Loading certificate usage…";
        try
        {
            var result = await Task.Run(() => CertificateInventory.ReadUses(source, row.Sha256, token), token);
            if (IsDisposed || token.IsCancellationRequested || Source != source || Selected?.Sha256 != row.Sha256)
                return;
            foreach (var use in result)
            {
                var index = uses.Rows.Add(use.Computer, use.ClientApplication,
                    use.ServerApplication, use.Peer, use.EndpointApplication, use.Evidence, use.Role,
                    use.ChainIndex < 0 ? null! : (object)(use.ChainIndex + 1),
                    use.Observations, CertificateInventory.At(use.FirstUs),
                        CertificateInventory.At(use.LastUs));
                uses.Rows[index].Tag = use;
            }
            usageStatus.Text = $"{result.Count:N0} usage groups shown (maximum {CertificateInventory.MaximumUses}). " +
                "Chain position 1 is the leaf.";
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (!IsDisposed && selectedKey == key && !token.IsCancellationRequested)
                usageStatus.Text = "Usage unavailable. " + error.Message;
        }
    }

    private async Task ExportAsync(bool nativeViewer)
    {
        if (Selected is not { } row || Source is not { } source)
            return;
        string? path = null;
        var pem = false;
        if (!nativeViewer)
        {
            const int FingerprintPrefixLength = 16;
            using var dialog = new SaveFileDialog
            {
                Filter =
                "Certificate DER (*.cer)|*.cer|Certificate PEM (*.pem)|*.pem",
                FileName = row.Sha256[..Math.Min(FingerprintPrefixLength, row.Sha256.Length)] + ".cer"
            };
            if (dialog.ShowDialog(this) != DialogResult.OK)
                return;
            path = dialog.FileName;
            pem = dialog.FilterIndex == 2;
        }
        export.Enabled = inspect.Enabled = false;
        Status.Text = "Loading public certificate data…";
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(ClosingToken);
        cancellation.CancelAfter(UiTheme.CertificateLoadTimeout);
        try
        {
            var der = await Task.Run(() => CertificateInventory.ReadDer(source,
                row.Sha256, cancellation.Token), cancellation.Token);
            if (IsDisposed || Source != source || cancellation.IsCancellationRequested)
                return;
            if (nativeViewer)
                DisplayCertificate(der, Handle);
            else
            {
                var contents = pem ? Encoding.ASCII.GetBytes(PemEncoding.WriteString("CERTIFICATE", der)) : der;
                await ExportFile.WriteAsync(path!, (stream, token) => stream.WriteAsync(contents, token).AsTask(),
                    cancellation.Token, source);
            }
            if (!IsDisposed && Source == source)
                Status.Text = nativeViewer ? "Public certificate opened." : "Public certificate exported.";
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (!IsDisposed && Source == source)
                Status.Text = "Certificate operation failed. " + error.Message;
        }
        finally
        {
            if (!IsDisposed)
                export.Enabled = inspect.Enabled = Selected is not null;
        }
    }

    public override void Reset()
    {
        pages.Reset();
        base.Reset();
    }

    public override void Pause()
    {
        CancelDetailLoad();
        selectedKey = "";
        base.Pause();
    }

    protected override void ClearResult()
    {
        CancelDetailLoad();
        selectedKey = "";
        rows = [];
        applying = true;
        grid.Rows.Clear();
        applying = false;
        uses.Rows.Clear();
        usageStatus.Text = "Select a certificate to inspect observed usage.";
        export.Enabled = inspect.Enabled = previous.Enabled = next.Enabled = false;
        export.Visible = inspect.Visible = false;
        details.Clear("Select a certificate to inspect metadata and observed usage.");
        grid.SetEmptyState(Source is null ? "No Certificate Evidence Loaded" : "Loading Certificates…",
            "Connect to a capture with observed public certificates.", Source is null ? "Connect…" : "",
            Source is null ? Connect : null);
    }
}

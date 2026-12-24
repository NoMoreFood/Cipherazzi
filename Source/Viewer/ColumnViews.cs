namespace Cipherazzi.Viewer;

internal sealed class ColumnViews
{
    public const int MaximumNameLength = 64;
    private const int MaximumSavedViews = 32;
    private const string DefaultName = "Default";
    private const string PersonalName = "My Columns";
    private sealed record Preset(string Name, params string[] Columns);

    // Each table has its own field vocabulary, including secondary tables on the same tab.
    private static readonly Dictionary<string, (string Title, Preset[] Presets)> Tables = new()
    {
        ["ConnectionsGrid"] = ("Connections",
        [
            new("Traffic Overview", "Time", "Source", "Destination", "Transport", "Tls", "Process", "State"),
            new("Process and Service Ownership", "Process", "ClientServiceName", "ServerServiceName",
                "ClientOwner", "ServerOwner", "Peer", "Computer", "Time"),
            new("TLS Negotiation", "Peer", "Tls", "Cipher", "Group", "KeyExchange", "Authentication",
                "Signature", "EndpointSignature", "SelectedAlpn", "HelloLatency"),
            new("PQC Assessment", "Peer", "Process", "GroupClass", "Group", "GroupComponents", "GroupStatus",
                "EndpointAuthClass", "Confirmation", "Findings"),
            new("Handshake Failures", "Time", "Peer", "State", "Alert", "AlertLevel", "AlertSide",
                "HelloLatency", "Retry", "Confirmation", "Termination"),
            new("Certificate Review", "Peer", "Tls", "Certificate", "CertificateVisibility",
                "EndpointPeerVerification", "Authentication", "Time")
        ]),
        ["AnalyticsGrid"] = ("Analytics",
        [
            new("Traffic Share", "Name", "Count", "Percent"),
            new("Handshake Latency", "Name", "Mean", "Maximum", "Count")
        ]),
        ["EndpointGrid"] = ("Endpoint Telemetry",
        [
            new("Provider Activity", "Time", "Provider", "Pid", "Kind", "Result"),
            new("Peer Security", "Peer", "Protocol", "Cipher", "Certificate", "Result", "Time")
        ]),
        ["LdapSpyGrid"] = ("LDAP Spy",
        [
            new("LDAP Activity", "Time", "Process", "Pid", "Kind", "Result", "Peer")
        ]),
        ["ReadinessGrid"] = ("PQC Readiness",
        [
            new("Migration Summary", "Application", "Peer", "Total", "PqKey", "PqAuth", "Complete"),
            new("Evidence Gaps", "Application", "Peer", "UnknownKey", "KeyReasons", "UnknownAuth", "Total"),
            new("Classical Exposure", "Computer", "Application", "Peer", "Classical", "Total", "ChainPq")
        ]),
        ["CoverageGrid"] = ("Capture Coverage",
        [
            new("Collection Health", "Computer", "Updated", "Losses", "Status"),
            new("Capture Limits", "Computer", "Packets", "Truncated", "Limits", "Losses")
        ]),
        ["BaselineGrid"] = ("Baseline Changes",
        [
            new("Migration Trends", "Application", "Peer", "Change", "FirstPercent", "LastPercent"),
            new("Sample Coverage", "Computer", "Application", "Peer", "Before", "After")
        ]),
        ["CertificatesGrid"] = ("Certificates",
        [
            new("Expiration Review", "Subject", "Expires", "Issuer", "Last", "Observations"),
            new("Cryptographic Strength", "Subject", "KeyClass", "Key", "SignatureClass", "Signature", "Expires"),
            new("Key Reuse", "Subject", "Reuse", "Computers", "Applications", "Observations", "Sha256")
        ]),
        ["CertificateUsesGrid"] = ("Certificate Usage",
        [
            new("Application Inventory", "Computer", "Client", "Server", "Peer", "Observations"),
            new("Chain Evidence", "Peer", "Role", "Position", "Evidence", "Reporter", "Last")
        ]),
        ["PolicyGrid"] = ("Policy Results",
        [
            new("Compliance Summary", "Policy", "Applicable", "Pass", "Violations"),
            new("Exceptions", "Policy", "Violations", "Unknown")
        ]),
        ["PolicyExamplesGrid"] = ("Policy Examples",
        [
            new("Remediation", "Application", "Peer", "Status", "Reasons"),
            new("Trace to Source", "Computer", "Observation", "Peer", "Application")
        ]),
        ["HttpSpyGrid"] = ("HTTP Spy",
        [
            new("Request Activity", "Time", "Method", "Host", "Path", "Status", "Process"),
            new("Response Performance", "Host", "Method", "Status", "Duration", "Size", "Type", "Path"),
            new("Decryption Status", "Time", "Process", "Host", "Protocol", "State", "Path")
        ])
    };

    private readonly ViewerSettings settings;
    private readonly ResultGrid grid;
    private readonly List<NamedColumnView> presets;
    public List<ColumnSetting> Defaults { get; }
    public string Title => Tables[grid.Name].Title;
    public event Action? Applied;
    private ColumnViewSet State => settings.ColumnViewSets.GetValueOrDefault(grid.Name) ?? new("", []);
    private bool Connections => grid.Name == "ConnectionsGrid";
    private List<ColumnSetting> Personal => Connections ? settings.Columns :
        settings.ViewColumns.GetValueOrDefault(grid.Name) ?? Defaults;
    private List<ColumnSetting> preferred = [];

    public ColumnViews(ViewerSettings settings, ResultGrid grid)
    {
        this.settings = settings;
        this.grid = grid;
        grid.AllowUserToOrderColumns = true;
        Defaults = Connections ? new ViewerSettings().Columns : Capture(grid);
        var columns = Defaults.ToDictionary(column => column.Name);
        presets = [new(DefaultName, Defaults), .. Tables[grid.Name].Presets.Select(preset =>
            new NamedColumnView(preset.Name, preset.Columns.Select(name => columns[name] with { Visible = true })
                .ToList()))];
        var headerMenu = CreateMenu(grid, () => [this]);
        foreach (DataGridViewColumn column in grid.Columns)
            column.HeaderCell.ContextMenuStrip = headerMenu;
        Apply();
    }

    public static void ValidateName(string grid, string name, List<NamedColumnView> existing)
    {
        if (name.Length is 0 or > MaximumNameLength || name != name.Trim() || name.Any(char.IsControl))
            throw new InvalidDataException($"Enter a view name of up to {MaximumNameLength} characters.");
        if (!Tables.TryGetValue(grid, out var table))
            throw new InvalidDataException("Unknown table in column view settings.");
        if (existing.Count >= MaximumSavedViews)
            throw new InvalidDataException($"Each table supports up to {MaximumSavedViews} saved views.");
        bool Matches(string other) => name.Equals(other, StringComparison.OrdinalIgnoreCase);
        if (Matches(DefaultName) || Matches(PersonalName) || table.Presets.Any(item => Matches(item.Name)) ||
            existing.Any(item => Matches(item.Name)))
            throw new InvalidDataException("That view name is already in use for this table.");
    }

    public static List<ColumnSetting> Capture(DataGridView table) => table.Columns.Cast<DataGridViewColumn>()
        .OrderBy(column => column.DisplayIndex)
        .Select(column => new ColumnSetting(column.Name, column.Visible, Math.Clamp(
            (int)Math.Round(column.Width * UiTheme.DefaultDpiF / table.DeviceDpi),
            ViewerSettings.MinimumColumnWidth, ViewerSettings.MaximumColumnWidth))).ToList();

    public bool Includes(string name) => preferred.Any(item => item.Name == name && item.Visible);

    // Grouping can temporarily hide fields in PQC Readiness. Preserve the choices for other groupings.
    public List<ColumnSetting> CurrentColumns() => Capture(grid).Select(item =>
        item with { Visible = Includes(item.Name) }).ToList();

    public void Apply()
    {
        // A named view only specifies displayed fields. Keep the others available to the picker.
        var state = State;
        var view = presets.Concat(state.Saved).FirstOrDefault(item => item.Name == state.Selected);
        var fields = view?.Columns ?? Personal;
        var available = Defaults.Select(item => item.Name).ToHashSet();
        var requested = fields.Where(item => available.Contains(item.Name)).ToList();
        if (!requested.Any(item => item.Visible))
            requested = Defaults;
        var names = requested.Select(item => item.Name).ToHashSet();
        preferred = [.. requested, .. Defaults.Where(item => !names.Contains(item.Name))
            .Select(item => view is null ? item : item with { Visible = false })];

        // Reveal the destination columns before moving focus off a column about to be hidden.
        var first = grid.IsHandleCreated ? grid.FirstDisplayedScrollingRowIndex : -1;
        var selected = grid.CurrentCell;
        grid.SuspendLayout();
        try
        {
            foreach (var item in preferred.Where(item => item.Visible))
                grid.Columns[item.Name]!.Visible = true;
            if (selected?.OwningColumn is { } current && !Includes(current.Name))
                grid.CurrentCell = grid.Rows[selected.RowIndex].Cells[preferred.First(item => item.Visible).Name];
            foreach (var (item, index) in preferred.Select((item, index) => (item, index)))
            {
                var column = grid.Columns[item.Name]!;
                column.Visible = item.Visible;
                column.DisplayIndex = index;
                if (column.InheritedAutoSizeMode == DataGridViewAutoSizeColumnMode.Fill)
                    column.FillWeight = item.Width;
                else
                    column.Width = Math.Max(column.MinimumWidth,
                        (int)Math.Round(item.Width * grid.DeviceDpi / UiTheme.DefaultDpiF));
            }
            Applied?.Invoke();
        }
        finally { grid.ResumeLayout(true); }
        if (first >= 0 && first < grid.RowCount && grid.Visible)
            grid.FirstDisplayedScrollingRowIndex = first;
        if (grid.IsHandleCreated && grid.HorizontalScrollingOffset != 0)
            grid.HorizontalScrollingOffset = 0;
    }

    private void Commit(ColumnViewSet state, List<ColumnSetting>? personal = null)
    {
        // Save a candidate first so a failed write leaves the current table and named views intact.
        var candidate = settings.Copy();
        candidate.ColumnViewSets[grid.Name] = state;
        if (personal is not null)
        {
            if (Connections)
                candidate.Columns = personal;
            else
                candidate.ViewColumns[grid.Name] = personal;
        }
        candidate.Save(settings.PersistencePath);
        settings.ColumnViewSets = candidate.ColumnViewSets;
        settings.Columns = candidate.Columns;
        settings.ViewColumns = candidate.ViewColumns;
        Apply();
    }

    public void Save(string name, string? editing, List<ColumnSetting> columns)
    {
        var saved = State.Saved.Where(item => item.Name != editing).ToList();
        if (name.Length == 0 && editing is null)
        {
            Commit(new("", saved), columns);
            return;
        }
        ValidateName(grid.Name, name, saved);
        saved.Add(new(name, columns.Where(item => item.Visible).ToList()));
        Commit(new(name, saved));
    }

    private void AddMenu(ToolStripItemCollection items)
    {
        var state = State;
        var hasPersonal = !Personal.Where(item => item.Visible).SequenceEqual(Defaults.Where(item => item.Visible));
        var selected = state.Selected.Length > 0 || hasPersonal ? state.Selected : DefaultName;
        void Change(ColumnViewSet next, List<ColumnSetting>? columns = null)
        {
            try { Commit(next, columns); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or
                InvalidDataException or ArgumentException)
            {
                MessageBox.Show(grid.FindForm(), error.Message, "Could Not Save View");
            }
        }
        void Choice(string name, string caption)
        {
            var item = new ToolStripMenuItem(caption.Replace("&", "&&")) { Checked = selected == name };
            item.Click += (_, _) => Change(state with { Selected = name });
            items.Add(item);
        }
        foreach (var preset in presets)
            Choice(preset.Name, preset.Name);
        if (hasPersonal || state.Saved.Count > 0)
            items.Add(new ToolStripSeparator());
        if (hasPersonal)
            Choice("", PersonalName);
        foreach (var saved in state.Saved.OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase))
            Choice(saved.Name, saved.Name);

        // Open the same searchable picker from the toolbar and the column headers.
        void Edit(string? name)
        {
            using var dialog = new SettingsDialog(settings, grid, this, name);
            UiLayout.ShowDialog(dialog, grid);
        }
        items.Add(new ToolStripSeparator());
        if (!Connections)
        {
            var toggle = new ToolStripMenuItem("Show Columns");
            var columns = CurrentColumns();
            var visibleCount = columns.Count(column => column.Visible);
            foreach (var field in columns)
            {
                var item = new ToolStripMenuItem(grid.Columns[field.Name]!.HeaderText)
                {
                    Checked = field.Visible,
                    Enabled = !field.Visible || visibleCount > 1
                };
                item.Click += (_, _) => Change(state with { Selected = "" }, columns.Select(column =>
                    column.Name == field.Name ? column with { Visible = !field.Visible } : column).ToList());
                toggle.DropDownItems.Add(item);
            }
            items.Add(toggle);
        }
        items.Add("Choose &Columns…", null, (_, _) => Edit(null));
        items.Add("&Save View As…", null, (_, _) => Edit(""));
        if (state.Saved.Any(item => item.Name == selected))
        {
            items.Add("&Edit View…", null, (_, _) => Edit(selected));
            items.Add("&Delete View…", null, (_, _) =>
            {
                if (MessageBox.Show(grid.FindForm(), $"Delete “{selected}” from {Title}?", "Delete View",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) ==
                    DialogResult.Yes)
                    Change(new("", state.Saved.Where(item => item.Name != selected).ToList()));
            });
        }
    }

    public static ContextMenuStrip CreateMenu(Control owner, Func<IReadOnlyList<ColumnViews>> getTables)
    {
        var menu = new ContextMenuStrip { AccessibleName = "Column Views" };
        menu.Opening += (_, e) =>
        {
            menu.Font = owner.Font;
            foreach (var item in menu.Items.Cast<ToolStripItem>().ToArray())
                item.Dispose();
            var tables = getTables();
            if (tables.Count == 1)
                tables[0].AddMenu(menu.Items);
            else
                foreach (var table in tables)
                {
                    var group = new ToolStripMenuItem(table.Title);
                    table.AddMenu(group.DropDownItems);
                    menu.Items.Add(group);
                }
            e.Cancel = tables.Count == 0;
        };
        owner.Disposed += (_, _) => menu.Dispose();
        return menu;
    }
}

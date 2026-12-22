namespace Cipherazzi.Viewer;

internal sealed class FilterDialog : Form
{
    private sealed record FieldChoice(ObservationField Value, string Caption);
    private sealed record ComparisonChoice(FilterComparison Value, string Caption);
    private readonly ViewerSettings settings;
    private readonly InvestigationTarget target;
    private readonly Query original;
    private Query loaded;
    private readonly ChoiceBox saved = new()
    {
        AutoSize = true,
        AccessibleName = "Saved Searches"
    };

    private readonly InputTextBox search = new()
    {
        MaxLength = Query.MaximumSearchLength,
        AccessibleName = "Filter Search Text"
    };
    private readonly ChoiceBox protocol = new()
    {
        DropDownStyle = ComboBoxStyle.DropDown,
        AutoSize = true,
        MaxLength = Query.MaximumProtocolLength,
        AccessibleName = "Filter Protocol"
    };
    private readonly CheckBox partial = new() { Text = "Partial E&xchanges", AutoSize = true };
    private readonly DateTimePicker from = DatePicker("Observation Start (UTC)");
    private readonly DateTimePicker to = DatePicker("Observation End (UTC)");
    private readonly DataGridView conditions = new()
    { Name = "FieldConditions", AccessibleName = "All Matching Conditions" };
    private readonly InputTextBox name = new()
    { MaxLength = SavedSearch.MaximumNameLength, AccessibleName = "Saved Search Name" };
    private readonly Label message = new() { AutoSize = true, Dock = DockStyle.Fill, UseMnemonic = false };
    private readonly CommandButton delete = new() { Text = "&Delete Search", AutoSize = true, Visible = false };
    private readonly CommandButton remove = new() { Text = "Re&move Condition", AutoSize = true, Visible = false };
    private readonly CommandButton add = new() { Text = "Add &Condition", AutoSize = true };
    private bool loading;
    public Query? SelectedQuery { get; private set; }
    internal static readonly string[] ProtocolNames = ["All Protocols", "TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0",
        "SSL 3.0", "SSL 2.0", "DTLS 1.3", "DTLS 1.2", "DTLS 1.0", "SSH 2.0", "WireGuard", "IKEv1", "IKEv2",
        "OpenVPN", "SMB", "RDP", "TDS", "Kerberos", "LDAP", "HTTP", "DCE/RPC", "SMTP", "IMAP", "POP3",
        "FTP", "PostgreSQL", "MySQL", "IPsec", "DNS", "RADIUS",
        "Redis", "MongoDB", "MQTT", "AMQP", "SSH 1.x", "Google QUIC", "QUIC Drafts", "SMB over QUIC",
        "SCTP", "RDP-UDP", "PPTP", "L2TP", "MACsec", "Unknown"];

    public FilterDialog(ViewerSettings settings, Query query, InvestigationTarget target, Font font)
    {
        this.settings = settings;
        this.target = target;
        original = loaded = query.CopyScope();
        Text = target == InvestigationTarget.Endpoints ? "Endpoint Filters" : "Connection Filters";
        Font = font;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(UiTheme.DefaultDpi, UiTheme.DefaultDpi);

        ClientSize = new Size(760, 550);
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = MaximizeBox = false;
        ShowInTaskbar = false;
        var hints = UiLayout.DialogHints(this);
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 1, RowCount = 7
        };
        root.ColumnStyles.Add(new(SizeType.Percent, 100));
        root.StretchRow(2);

        // Pair the search and protocol controls above the two inclusive UTC bounds.
        var criteria = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 4, RowCount = 2, Margin = Padding.Empty
        };
        criteria.StretchColumns(1, 3);
        criteria.AddField("Sea&rch", search, 0, hints, target == InvestigationTarget.Endpoints ?
            "Find text in endpoint reports, including the provider, process, peer and result." :
            "Find text in connections, including server names, addresses, processes, accounts and ciphers.");
        var protocolLabel = hints.FieldLabel("&Protocol", protocol,
            "Choose a protocol or type its exact recorded name. Select All Protocols to remove this restriction.");
        protocolLabel.Margin = new Padding(14, 4, 10, 4);
        criteria.Controls.Add(protocolLabel, 2, 0);
        var choices = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, Margin = Padding.Empty, WrapContents = false
        };
        protocol.Items.AddRange(ProtocolNames);
        protocol.Margin = new Padding(0, 3, 8, 3);
        partial.Visible = target == InvestigationTarget.Connections;
        partial.Anchor = AnchorStyles.Left;
        choices.Controls.AddRange([protocol, partial]);
        criteria.Controls.Add(choices, 3, 0);
        const string dateHint = "Checking either date replaces the view's time range. " +
            "Leave both unchecked to use the view's range.";
        criteria.AddField("&From (UTC)", from, 1, hints,
            "Include observations at or after this UTC time. " + dateHint);
        var toLabel = hints.FieldLabel("&To (UTC)", to,
            "Include observations through the selected UTC second. " + dateHint);
        toLabel.Margin = protocolLabel.Margin;
        criteria.Controls.Add(toLabel, 2, 1);
        to.Margin = new Padding(0, 3, 0, 3);
        criteria.Controls.Add(to, 3, 1);
        root.Controls.Add(criteria, 0, 0);

        var actions = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 3, Margin = new Padding(0, 6, 0, 3)
        };
        actions.StretchColumns(2);
        var heading = UiLayout.Heading(this, "Match All Conditions");
        heading.Margin = new Padding(0, 0, 16, 0);
        actions.Controls.Add(heading, 0, 0);
        actions.Controls.Add(add, 1, 0);
        actions.Controls.Add(remove, 2, 0);
        root.Controls.Add(actions, 0, 1);

        // Named conditions intersect; socket roles remain client/server even on a reporting server endpoint.
        ResultGrid.Configure(conditions);
        conditions.ReadOnly = false;
        conditions.Margin = Padding.Empty;
        conditions.AccessibleDescription = "Add a condition for each field to test. Every condition must match.";
        conditions.EditMode = DataGridViewEditMode.EditOnEnter;
        conditions.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        var fields = Enum.GetValues<ObservationField>().Where(field => target == InvestigationTarget.Endpoints ?
            field != ObservationField.FlowId : field is not (ObservationField.Provider or ObservationField.EventId)).Select(field => new FieldChoice(field, field switch
            {
                ObservationField.ClientProcess => "Client Process",
                ObservationField.ServerProcess => "Server Process",
                ObservationField.ServerName => "Server Name / Peer",
                ObservationField.ClientAddress => "Client Address",
                ObservationField.ServerAddress => "Server Address",
                ObservationField.ClientPort => "Client Port",
                ObservationField.ServerPort => "Server Port",
                ObservationField.EventId => "Event ID",
                ObservationField.CaptureId => "Capture ID",
                ObservationField.FlowId => "Flow ID",
                ObservationField.ProcessId => "Process ID",
                ObservationField.KeyClass => "Key Class",
                ObservationField.State =>
                    target == InvestigationTarget.Endpoints ? "Result" : "State",
                _ => field.ToString()
            })).ToArray();
        conditions.Columns.Add(new DataGridViewComboBoxColumn
        {
            Name = "Field",
            HeaderText = "Field",
            FlatStyle = FlatStyle.Flat,
            ToolTipText = "Choose which property to test. Client and server refer to connection roles.",
            DataSource = fields,
            ValueMember = "Value",
            DisplayMember = "Caption",
            FillWeight = 32,
            MinimumWidth = 135
        });
        conditions.Columns.Add(new DataGridViewComboBoxColumn
        {
            Name = "Comparison",
            HeaderText = "Comparison",
            FlatStyle = FlatStyle.Flat,
            ToolTipText = "Choose how to match. Is Observed and Not Observed check whether a value was recorded.",
            ValueMember = "Value",
            DisplayMember = "Caption",
            FillWeight = 27,
            MinimumWidth = 130
        });
        conditions.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "Value",
            HeaderText = "Value",
            ToolTipText = "Enter literal text, a port or a process ID. Presence checks need no value.",
            MaxInputLength = FieldFilter.MaximumValueLength,
            FillWeight = 41,
            MinimumWidth = 150
        });
        root.Controls.Add(conditions, 0, 2);

        // Keep saved searches and their immediate save and delete actions together.
        root.Controls.Add(UiLayout.Heading(this, "Saved Searches"), 0, 3);
        var searches = UiLayout.DialogFields(2, 3);
        searches.AddField("&Select", saved, 0, hints,
            "Load a saved search for this view. Current Filters restores the filters active when the dialog opened.");
        searches.Controls.Add(delete, 2, 0);
        searches.AddField("&Name", name, 1, hints,
            $"Enter up to {SavedSearch.MaximumNameLength} characters. Reusing a name replaces that search " +
            "for this type of observation.");
        var save = new CommandButton { Text = "Sa&ve Search", AutoSize = true };
        delete.Anchor = save.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        delete.Margin = save.Margin = new Padding(8, 3, 0, 3);
        searches.Controls.Add(save, 2, 1);
        root.Controls.Add(searches, 0, 4);
        root.Controls.Add(message, 0, 5);
        var clear = new CommandButton { Text = "C&lear Filters", AutoSize = true };
        var apply = new CommandButton { Text = "&Apply Filters", AutoSize = true };
        root.Controls.Add(UiLayout.DialogButtons(out var cancel, apply, clear), 0, 6);
        Controls.Add(root);
        AcceptButton = apply;
        CancelButton = cancel;
        hints.SetHints(
            (partial, "Show only connections where the collector saw part of the negotiation."),
            (heading, conditions.AccessibleDescription),
            (add, "Add a field, comparison and value. All conditions must match. " +
                $"You can add up to {Query.MaximumConditions} conditions."),
            (remove, "Remove the selected condition from this filter. Other conditions stay in place."),
            (clear, "Clear search text, protocol, dates and all conditions. Saved searches stay available."),
            (save, "Save the filters under this name immediately. An existing search with the same name is replaced."),
            (delete, "Delete the selected saved search immediately. The current filter fields stay as they are."),
            (apply, "Apply these filters and show matching observations from the first page."),
            (cancel, "Close without applying the filters. Searches already saved or deleted stay changed."));
        hints.ExplainDisabled(actions);

        // Keep the grid's cell-specific guidance while editing. Presence checks ignore any typed value.
        conditions.CellFormatting += (_, e) =>
        {
            if (e.ColumnIndex != 2 || e.RowIndex < 0)
                return;
            var cell = conditions.Rows[e.RowIndex].Cells[e.ColumnIndex];
            e.Value = cell.ReadOnly ? "No Value Needed" : cell.Value ?? "";
            e.FormattingApplied = true;
        };
        conditions.EditingControlShowing += (_, e) =>
        {
            if (conditions.CurrentCell is { } cell)
                hints.SetHints((e.Control, cell.ToolTipText));
        };
        conditions.CellValueChanged += (_, e) => { if (!loading && e.RowIndex >= 0) UpdateRow(e.RowIndex); };
        conditions.CurrentCellDirtyStateChanged += (_, _) =>
        {
            if (conditions.IsCurrentCellDirty && conditions.CurrentCell is DataGridViewComboBoxCell)
                conditions.CommitEdit(DataGridViewDataErrorContexts.Commit);
        };
        conditions.CurrentCellChanged += (_, _) => remove.Visible = conditions.CurrentRow is not null;
        conditions.DataError += (_, e) =>
        {
            e.ThrowException = false;
            Error("Choose a supported field and comparison.");
        };
        add.Click += (_, _) =>
        {
            if (conditions.RowCount == Query.MaximumConditions)
                return;
            var index = conditions.Rows.Add(ObservationField.Computer, FilterComparison.Contains, "");
            UpdateRow(index);
            conditions.CurrentCell = conditions.Rows[index].Cells[2];
            add.Enabled = conditions.RowCount < Query.MaximumConditions;
        };
        remove.Click += (_, _) =>
        {
            if (conditions.CurrentRow is { } row)
                conditions.Rows.Remove(row);
            add.Enabled = conditions.RowCount < Query.MaximumConditions;
        };
        clear.Click += (_, _) => SetScope(new("", "", false, PageCursor.Newest));
        saved.SelectedIndexChanged += (_, _) =>
        {
            if (loading)
                return;
            if (saved.SelectedItem is SavedSearch item)
            {
                SetScope(item.Query);
                name.Text = item.Name;
            }
            else
            {
                SetScope(original);
                name.Clear();
            }
            delete.Visible = saved.SelectedItem is SavedSearch;
        };
        save.Click += (_, _) => Persist(false);
        delete.Click += (_, _) => Persist(true);
        apply.Click += (_, _) =>
        {
            try { SelectedQuery = ReadScope(); DialogResult = DialogResult.OK; }
            catch (InvalidDataException error) { Error(error.Message); }
        };
        saved.DisplayMember = nameof(SavedSearch.Name);
        PopulateSaved();
        SetScope(query);
        void Metrics()
        {
            protocol.FitItems();
            MinimumSize = new Size(UiLayout.DialogWidth(this, 680), LogicalToDeviceUnits(490));
            foreach (var picker in new[] { from, to })
            {
                picker.MinimumSize = new Size(TextRenderer.MeasureText("2026-12-31 23:59:59", Font).Width +
                    48 * DeviceDpi / UiTheme.DefaultDpi, 0);
                picker.Width = picker.MinimumSize.Width;
            }
        }
        UiLayout.TrackTextMetrics(this, Metrics);
        UiTheme.Apply(this, settings.Theme);
    }

    private static DateTimePicker DatePicker(string accessibleName) => new()
    {
        Format = DateTimePickerFormat.Custom,
        CustomFormat = "yyyy-MM-dd HH:mm:ss",
        ShowCheckBox = true,
        AccessibleName = accessibleName,
        Anchor = AnchorStyles.Left | AnchorStyles.Right,
        MinDate = DateTime.UnixEpoch,
        Value = DateTime.UtcNow
    };

    private void PopulateSaved(string? selected = null)
    {
        loading = true;
        saved.Items.Clear();
        saved.Items.Add("Current Filters");
        saved.Items.AddRange(settings.SavedSearches.Where(item => item.Target == target).Cast<object>().ToArray());
        saved.SelectedIndex = selected is null ? 0 : saved.Items.Cast<object>().ToList()
            .FindIndex(item => item is SavedSearch search && search.Name.Equals(selected,
                StringComparison.OrdinalIgnoreCase));
        delete.Visible = saved.SelectedItem is SavedSearch;
        loading = false;
    }

    internal static void SelectProtocol(ComboBox protocol, string value)
    {
        if (value.Length > 0 && !protocol.Items.Contains(value))
            protocol.Items.Add(value);
        protocol.SelectedItem = value.Length == 0 ? ProtocolNames[0] : value;
    }

    internal void SetScope(Query query)
    {
        loading = true;
        loaded = query.CopyScope();
        search.Text = query.Search;
        SelectProtocol(protocol, query.Protocol);
        partial.Checked = query.Incomplete;
        from.Value = query.FromUs == 0 ? DateTime.UtcNow.AddDays(-1) :
            DateTime.UnixEpoch.AddTicks(query.FromUs * TimeSpan.TicksPerMicrosecond);
        to.Value = query.ToUs == long.MaxValue ? DateTime.UtcNow :
            DateTime.UnixEpoch.AddTicks(query.ToUs * TimeSpan.TicksPerMicrosecond);
        from.Checked = query.FromUs != 0;
        to.Checked = query.ToUs != long.MaxValue;
        conditions.Rows.Clear();
        foreach (var condition in query.Conditions)
        {
            var index = conditions.Rows.Add(condition.Field, condition.Comparison, condition.Value);
            UpdateRow(index);
        }
        add.Enabled = conditions.RowCount < Query.MaximumConditions;
        remove.Visible = conditions.CurrentRow is not null;
        message.Text = "";
        loading = false;
    }

    private void UpdateRow(int index)
    {
        var row = conditions.Rows[index];
        if (row.Cells[0].Value is not ObservationField field)
            return;
        var wasLoading = loading;
        loading = true;
        var numeric = new FieldFilter(field, FilterComparison.Equals).Numeric;
        var cell = (DataGridViewComboBoxCell)row.Cells[1];
        var comparison = cell.Value is FilterComparison selected ? selected : FilterComparison.Contains;
        if (numeric && comparison is FilterComparison.Contains or FilterComparison.StartsWith)
            comparison = FilterComparison.Equals;
        cell.DataSource = Enum.GetValues<FilterComparison>().Where(value => !numeric ||
            value is not (FilterComparison.Contains or FilterComparison.StartsWith)).Select(value =>
                new ComparisonChoice(value, value switch
                {
                    FilterComparison.Contains => "Contains",
                    FilterComparison.Equals => "Equals",
                    FilterComparison.StartsWith => "Starts With",
                    FilterComparison.NotEquals => "Does Not Equal",
                    FilterComparison.Observed => "Is Observed",
                    _ => "Not Observed"
                })).ToArray();
        cell.Value = comparison;
        var value = row.Cells[2];
        value.ReadOnly = comparison is FilterComparison.Observed or FilterComparison.NotObserved;
        value.Style.ForeColor = value.ReadOnly ? UiTheme.Muted : UiTheme.Foreground;
        row.Cells[0].ToolTipText = field switch
        {
            ObservationField.Process => "Match the executable name or path on either side of the connection.",
            ObservationField.ServerName => "Match the server name or peer recorded for the observation.",
            ObservationField.KeyClass => "Match the recorded key establishment classification.",
            ObservationField.Provider => "Match the source that reported this endpoint event.",
            _ => conditions.Columns[0].ToolTipText
        };
        cell.ToolTipText = comparison switch
        {
            FilterComparison.NotEquals => "Require a recorded value that differs from the entry. Missing values " +
                "are excluded.",
            FilterComparison.Observed => "Include observations with a recorded value for this field.",
            FilterComparison.NotObserved => "Include observations where this field was missing or empty.",
            FilterComparison.Contains => "Match the text anywhere in the selected field.",
            FilterComparison.StartsWith => "Match the text at the beginning of the selected field.",
            _ => "Match the whole field value."
        };
        value.ToolTipText = value.ReadOnly ? "This comparison only checks for a recorded value. Any entry is ignored." :
            field == ObservationField.FlowId ? "Enter a positive numeric flow ID." :
            field == ObservationField.ProcessId ? "Enter a positive numeric process ID." :
            numeric ? "Enter a port number from 1 to 65535." :
                $"Enter up to {FieldFilter.MaximumValueLength} characters. Wildcards are treated as literal text.";
        loading = wasLoading;
    }

    internal Query ReadScope()
    {
        conditions.EndEdit();
        var fields = conditions.Rows.Cast<DataGridViewRow>().Select(row =>
        {
            if (row.Cells[0].Value is not ObservationField field ||
                row.Cells[1].Value is not FilterComparison comparison)
                throw new InvalidDataException("Choose a field and comparison for each condition.");
            return new FieldFilter(field, comparison, row.Cells[2].Value?.ToString() ?? "");
        }).ToArray();
        long Microseconds(DateTime value) => (DateTime.SpecifyKind(value, DateTimeKind.Utc).Ticks -
            DateTime.UnixEpoch.Ticks) / TimeSpan.TicksPerMicrosecond;
        var until = to.Checked ? Microseconds(to.Value) : long.MaxValue;
        if (to.Checked && until != loaded.ToUs)
            until = until / DatabaseSource.MicrosecondsPerSecond * DatabaseSource.MicrosecondsPerSecond +
                (DatabaseSource.MicrosecondsPerSecond - 1);
        var start = from.Checked ? Microseconds(from.Value) : 0;
        if (from.Checked && start != loaded.FromUs)
            start = start / DatabaseSource.MicrosecondsPerSecond * DatabaseSource.MicrosecondsPerSecond;
        var query = new Query(search.Text, protocol.Text == ProtocolNames[0] ? "" : protocol.Text,
            target == InvestigationTarget.Connections && partial.Checked, PageCursor.Newest)
        {
            FromUs = start,
            ToUs = until,
            Conditions = fields
        };
        query.Validate(target);
        return query;
    }

    private void Persist(bool deleting)
    {
        try
        {
            var prior = settings.SavedSearches;
            var candidate = prior.ToList();
            if (deleting && saved.SelectedItem is SavedSearch item)
                candidate.Remove(item);
            else
            {
                var search = new SavedSearch(name.Text.Trim(), target, ReadScope());
                search.Validate();
                candidate.RemoveAll(item => item.Target == target && item.Name.Equals(search.Name,
                    StringComparison.OrdinalIgnoreCase));
                candidate.Add(search);
                if (candidate.Count > ViewerSettings.MaximumSavedSearches)
                    throw new InvalidDataException(
                        $"At most {ViewerSettings.MaximumSavedSearches} saved searches are supported.");
            }
            settings.SavedSearches = candidate;
            try { settings.Save(settings.PersistencePath); }
            catch { settings.SavedSearches = prior; throw; }
            PopulateSaved(deleting ? null : name.Text.Trim());
            if (deleting)
                name.Clear();
            message.ForeColor = UiTheme.Foreground;
            message.Text = deleting ? "Search deleted." : "Search saved.";
        }
        catch (Exception error) when (error is InvalidDataException or IOException or
            UnauthorizedAccessException or ArgumentException)
        { Error("Saved search could not be changed. " + error.Message); }
    }

    private void Error(string text)
    {
        message.ForeColor = UiTheme.Error;
        message.Text = text;
    }
}

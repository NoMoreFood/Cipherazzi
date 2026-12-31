using System.Globalization;

namespace Cipherazzi.Viewer;

internal sealed class ReadinessView : JournalView
{
    private const int MaximumDisplayedCohorts = 1000;

    private readonly ComboBox window;
    private readonly ChoiceBox dimension = KeyChoice(PqcInsights.Dimensions);
    private readonly NumericUpDown samples = new()
    {
        Minimum = ViewerSettings.MinimumBaselineSamples,
        Maximum = ViewerSettings.MaximumBaselineSamples,
        Width = 85,
        AutoSize = true
    };
    private readonly Label summary = new()
    {
        AutoSize = true,
        Dock = DockStyle.Fill,
        UseMnemonic = false,
        Margin = new Padding(3, 5, 3, 6),
        Text = "TLS readiness is based on observed traffic and reported endpoint results."
    };
    private readonly EvidenceCard keyEvidence = new("Key Establishment");
    private readonly EvidenceCard authEvidence = new("Handshake Authentication");
    private readonly EvidenceCard completionEvidence = new("Endpoint Completion");
    private readonly Panel workspace = new() { AutoScroll = true, Dock = DockStyle.Fill, Margin = Padding.Empty };
    private readonly TableLayoutPanel root;
    private readonly TableLayoutPanel body;
    private readonly ColumnViews readinessColumns;
    private readonly ResultGrid grid = new()
    {
        Name = "ReadinessGrid",
        AccessibleName = "PQC Readiness by Observed Cohort"
    };
    private readonly ResultGrid coverage = new()
    {
        Name = "CoverageGrid",
        AccessibleName = "Capture Coverage by Computer"
    };
    private readonly ResultGrid changes = new()
    {
        Name = "BaselineGrid",
        AccessibleName = "Changes From Migration Baseline"
    };
    private readonly PropertyInspector details = new();
    private readonly CommandButton capture = new() { Text = "Capture &Baseline…", AutoSize = true, Enabled = false };
    private readonly Label baselineLabel = new()
    {
        AutoSize = true,
        Dock = DockStyle.Fill,
        UseMnemonic = false,
        Text = "No Baseline Loaded. Changes describe observations; they do not establish an attack."
    };
    private MigrationBaseline? baseline;
    private ReadinessRow? displayed;
    private bool updatingRows;
    private bool fixedRange;
    private int BaselineMinutes => fixedRange ? 0 : WindowMinutes(window);
    public PqcSnapshot? Snapshot { get; private set; }
    protected override string ScopeKey => window.SelectedIndex + "\0" + dimension.Text;

    public ReadinessView(ViewerSettings settings) : base(settings)
    {
        // Lay out the nested evidence and coverage tables once their initial content is ready.
        SuspendLayout();
        window = WindowChoice();
        dimension.SelectedIndex = 0;
        dimension.AccessibleName = "Readiness Grouping";
        samples.Value = settings.BaselineMinimumSamples;
        samples.AccessibleName = "Minimum Observations in Each Baseline Cohort";
        var load = new CommandButton { Text = "Lo&ad Baseline…", AutoSize = true };
        var tools = Toolbar();
        tools.Controls.Add(Choice("&Time Range", window, WindowHint));
        tools.Controls.Add(Choice("&Group By", dimension,
            "Choose how to group observations for readiness and baseline comparisons. " +
            "The grouping determines which application and server columns appear."));
        tools.Controls.Add(capture);
        tools.Controls.Add(load);
        tools.Controls.Add(Choice("&Min. Samples", samples,
            "Require this many observations in both the baseline and current group to compare them. " +
            "Smaller groups are marked as having insufficient samples."));
        Hints.SetHints(
            (capture, "Save the current readiness results as a JSON file and use them as the baseline."),
            (load, "Compare current results with a saved baseline. Use the same grouping, filters and window length."));
        root = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 4
        };
        root.SuspendLayout();
        root.ColumnStyles.Add(new(SizeType.Percent, 100));
        root.StretchRow(3);
        root.Controls.Add(tools, 0, 0);
        root.Controls.Add(summary, 0, 1);
        var metrics = new TableLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            ColumnCount = 3,
            Margin = Padding.Empty
        };
        metrics.StretchColumns(0, 1, 2);
        metrics.Controls.Add(keyEvidence, 0, 0);
        metrics.Controls.Add(authEvidence, 1, 0);
        metrics.Controls.Add(completionEvidence, 2, 0);
        root.Controls.Add(metrics, 0, 2);
        foreach (var table in new[] { grid, coverage, changes })
            ResultGrid.Configure(table);
        foreach (var column in new[]
        {
            Column("Computer", "Computer", 125), Column("Application", "Application", 170),
            Column("Peer", "Server", 170), Column("Transport", "Transport", 80),
            Column("Total", "Count", 90, true), Column("PqKey", "PQ Keys %", 90),
            Column("PqAuth", "PQ Auth %", 90), Column("Complete", "Complete %", 105),
            Column("UnknownKey", "Unknown Keys %", 130), Column("KeyReasons", "Key Gap Reasons", 250),
            Column("UnknownAuth", "Unknown Auth %", 135),
            Column("Classical", "Classical Keys", 130, true), Column("ChainPq", "PQ Chain Signatures %", 180)
        })
            grid.Columns.Add(column);
        foreach (var name in new[] { "Computer", "Transport", "Classical", "ChainPq" })
            grid.Columns[name]!.Visible = false;
        foreach (var name in new[] { "PqKey", "PqAuth", "Complete", "UnknownKey", "UnknownAuth", "ChainPq" })
        {
            grid.Columns[name]!.ValueType = typeof(double);
            grid.Columns[name]!.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
            grid.Columns[name]!.DefaultCellStyle.Format = "N1";
        }
        grid.Columns["PqKey"]!.ToolTipText = "PQ and hybrid key establishment as a percentage of all observations.";
        grid.Columns["Total"]!.ToolTipText = "Observations in this cohort, including those with missing evidence.";
        grid.Columns["KeyReasons"]!.ToolTipText =
            "Reasons for unknown keys. Select a row for counts and percentages under Key Establishment.";
        grid.Columns["PqAuth"]!.ToolTipText =
            "Observed PQ server handshake signatures; certificate signatures are assessed separately.";
        foreach (var column in new[]
        {
            Column("Computer", "Computer", 160), Column("Sessions", "Sessions", 95, true),
            Column("Packets", "Packets", 130, true), Column("Losses", "Losses / Errors", 140, true),
            Column("Truncated", "Truncated", 120, true), Column("Limits", "Inspection Limits", 150, true),
            Column("Updated", "Last Heartbeat", 220), Column("Status", "Scope", 300)
        })
            coverage.Columns.Add(column);
        foreach (var column in new[]
        {
            Column("Computer", "Computer", 140), Column("Application", "Application", 230),
            Column("Peer", "Server", 180), Column("Change", "Observed Change", 380),
            Column("Before", "Baseline Samples", 150, true), Column("After", "Current Samples", 150, true),
            Column("FirstPercent", "Before %", 105), Column("LastPercent", "After %", 105)
        })
            changes.Columns.Add(column);
        readinessColumns = ConfigureColumns(grid);
        readinessColumns.Applied += ConfigureGrouping;
        ConfigureColumns(coverage);
        ConfigureColumns(changes);
        foreach (DataGridViewColumn column in grid.Columns)
            column.FillWeight = column.Width;
        grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        var split = UiLayout.Split(Orientation.Horizontal, new(1200, 600), 355);
        split.Panel1.Controls.Add(grid);
        split.Panel2.Controls.Add(details);
        var views = new WorkspaceTabs { Dock = DockStyle.Fill };
        foreach (var (name, control) in new (string, Control)[] { ("Readiness",
            split), ("Capture Coverage", coverage) })
        {
            var tab = new TabPage(name);
            tab.Controls.Add(control);
            views.TabPages.Add(tab);
        }
        var baselinePage = new TabPage("Baseline Changes");
        var baselineRoot = ResultsLayout(2, contentRow: 1);
        baselineRoot.Controls.Add(baselineLabel, 0, 0);
        baselineRoot.Controls.Add(changes, 0, 1);
        baselinePage.Controls.Add(baselineRoot);
        views.TabPages.Add(baselinePage);
        root.Controls.Add(views, 0, 3);
        workspace.Controls.Add(root);

        // Keep loading and error feedback visible while the evidence workspace scrolls.
        body = ResultsLayout(2, contentRow: 0);
        body.Controls.Add(workspace, 0, 0);
        body.Controls.Add(Status, 0, 1);
        Controls.Add(body);

        // Keep cohort rows and their evidence reachable when the toolbar and large text need more height.
        void LayoutMetrics()
        {
            var rowHeight = Math.Max(grid.RowTemplate.Height, grid.Font.Height + 8 * DeviceDpi / UiTheme.DefaultDpi);
            var tableHeight = grid.ColumnHeadersHeight + rowHeight * 3 +
                SystemInformation.HorizontalScrollBarHeight + grid.Font.Height / 2;
            var evidenceHeight = Math.Max(grid.Font.Height, details.Font.Height) * 9;
            split.MinimumSize = new Size(0, tableHeight + evidenceHeight + split.SplitterWidth);
            split.Panel1MinSize = tableHeight;
            split.Panel2MinSize = evidenceHeight;
            views.MinimumSize = new Size(0,
                split.MinimumSize.Height + views.Font.Height + 16 * DeviceDpi / UiTheme.DefaultDpi);
        }
        workspace.SizeChanged += (_, _) => root.MinimumSize = new Size(0, workspace.ClientSize.Height);
        FontChanged += (_, _) => LayoutMetrics();
        DpiChangedAfterParent += (_, _) => LayoutMetrics();
        grid.FontChanged += (_, _) => LayoutMetrics();
        LayoutMetrics();

        dimension.SelectedIndexChanged += (_, _) => { Reset(); RequestRefresh(); };
        dimension.AutoFitItems();
        grid.CurrentCellChanged += (_, _) =>
        {
            // A refresh can move the current cell while rows are added, expired or sorted.
            if (!updatingRows && grid.CurrentRow?.Tag is ReadinessRow row)
                ShowEvidence(row);
        };
        samples.ValueChanged += (_, _) => UpdateComparison();
        capture.Click += async (_, _) => await TrackAsync(CaptureBaselineAsync());
        load.Click += async (_, _) => await TrackAsync(LoadBaselineAsync());
        grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && grid.Rows[e.RowIndex].Tag is ReadinessRow { ServerName.Length: > 0 } row)
                Filter(row.ServerName);
        };
        ClearResult();
        root.ResumeLayout(false);
        ResumeLayout(true);
    }

    protected override void OnVisibleChanged(EventArgs e)
    {
        if (body is null)
        {
            base.OnVisibleChanged(e);
            return;
        }

        // Measure the nested scrolling workspace after its children finish changing visibility.
        body.SuspendLayout();
        root.SuspendLayout();
        try { base.OnVisibleChanged(e); }
        finally
        {
            root.ResumeLayout(true);
            body.ResumeLayout(true);
        }
    }

    protected override Func<DbConnection, CancellationToken, object> PrepareRead(DatabaseSource source, Query query)
    {
        fixedRange = query.HasDateRange;
        return PreparePqcRead(source, query, window, (string)dimension.SelectedItem!, includeReadiness: true);
    }

    protected override DateTime NextTimedRefresh(object result)
    {
        var minutes = BaselineMinutes;
        var rows = ((PqcSnapshot)result).Rows;
        return minutes == 0 || rows.Count == 0 ? DateTime.MaxValue :
            NextWindowExpiry(rows.Min(row => row.FirstUs), minutes);
    }

    protected override Func<DbConnection, CancellationToken, object> PrepareStatusRead(DatabaseSource source,
        Query query)
    {
        var since = Since(WindowMinutes(window));
        return (connection, token) => PqcInsights.ReadCoverage(source, query, since, long.MaxValue, token, connection);
    }

    protected override void ApplyStatusResult(object result)
    {
        if (Snapshot is null)
            return;
        // Packet totals and heartbeat times refresh the grid without changing baseline warnings.
        var coverageRows = (List<CoverageRow>)result;
        static (string, long, long, long) Health(CoverageRow row) =>
            (row.Computer, row.Losses, row.Truncated, row.InspectionLimits);
        var compare = baseline is not null && !ReferenceEquals(Snapshot.Coverage, coverageRows) &&
            !Snapshot.Coverage.Select(Health).SequenceEqual(coverageRows.Select(Health));
        Snapshot = Snapshot with { Coverage = coverageRows };
        UpdateRows(coverage, Snapshot.Coverage, row => row.Computer, row =>
            [row.Computer, row.Sessions, row.Packets, row.Losses, row.Truncated, row.InspectionLimits,
                CertificateInventory.At(row.LastUpdatedUs), row.Status]);
        if (compare)
            UpdateComparison();
    }

    private static void UpdateRows<T>(ResultGrid table, IEnumerable<T> items, Func<T, string> key,
        Func<T, object[]> values) where T : class
    {
        static bool Same(object? previous, T item) =>
            previous is ReadinessRow before && item is ReadinessRow after ?
                before.FirstUs == after.FirstUs && before.LastUs == after.LastUs && before.Total == after.Total &&
                before.ServerName == after.ServerName && before.Counts.Count == after.Counts.Count &&
                before.Counts.All(pair => after.Counts.GetValueOrDefault(pair.Key) == pair.Value) :
                Equals(previous, item);

        // Match by identity even when a user sort or a change in sample count moves a row.
        var selected = table.CurrentCell;
        var first = table.FirstDisplayedScrollingRowIndex;
        var anchor = first > 0 ? table.Rows[first] : null;
        var offset = table.HorizontalScrollingOffset;
        var remaining = table.Rows.Cast<DataGridViewRow>().ToDictionary(row => key((T)row.Tag!));
        var order = new Dictionary<DataGridViewRow, int>();
        var sorted = table.SortedColumn;
        var resort = false;
        foreach (var item in items)
        {
            if (!remaining.Remove(key(item), out var row))
            {
                row = table.Rows[table.Rows.Add(values(item))];
                row.Tag = item;
                resort = true;
            }
            else if (!Same(row.Tag, item))
            {
                // Attribute and evidence changes can leave every visible percentage unchanged.
                row.Tag = item;
                var cells = values(item);
                for (var index = 0; index < cells.Length; index++)
                {
                    if (Equals(row.Cells[index].Value, cells[index]))
                        continue;
                    row.Cells[index].Value = cells[index];
                    resort |= sorted?.Index == index;
                }
            }
            order.Add(row, order.Count);
        }
        foreach (var row in remaining.Values)
            table.Rows.Remove(row);

        // Preserve the user's sort, or follow the snapshot's ranking when the order changes.
        if (sorted is not null && resort)
            table.Sort(sorted, table.SortOrder == SortOrder.Descending ?
                System.ComponentModel.ListSortDirection.Descending : System.ComponentModel.ListSortDirection.Ascending);
        else if (sorted is null && order.Any(pair => pair.Key.Index != pair.Value))
            table.Sort(Comparer<DataGridViewRow>.Create((left, right) => order[left].CompareTo(order[right])));
        if (selected?.DataGridView == table && table.CurrentCell != selected)
            table.CurrentCell = selected;
        var top = first == 0 ? 0 : anchor?.Index ?? -1;
        if (top >= 0 && top < table.RowCount && top != table.FirstDisplayedScrollingRowIndex)
            table.FirstDisplayedScrollingRowIndex = top;
        if (offset != table.HorizontalScrollingOffset)
            table.HorizontalScrollingOffset = offset;
    }

    private void ConfigureGrouping()
    {
        var grouping = (string)dimension.SelectedItem!;
        grid.Columns["Computer"]!.Visible = grouping == "Collector computer" || readinessColumns.Includes("Computer");
        grid.Columns["Application"]!.Visible = grouping.EndsWith("application") &&
            readinessColumns.Includes("Application");
        grid.Columns["Peer"]!.Visible = grouping != "Collector computer" && readinessColumns.Includes("Peer");
        if (grid.Columns.GetFirstColumn(DataGridViewElementStates.Visible) is null)
            grid.Columns["Peer"]!.Visible = true;
        grid.SetEmptyState("No Readiness Observations", "Widen the time range or clear the current filters.",
            "Show All Observations", () => { window.SelectedIndex = AllObservationsWindowIndex; ClearFilters(); });
        coverage.SetEmptyState("No Capture Coverage Recorded", "Choose a journal with recorded capture-session health.",
            "Connect…", Connect);
    }

    protected override void ApplyResult(object result)
    {
        var position = workspace.AutoScrollPosition;
        var initial = Snapshot is null;
        if (initial)
            ConfigureGrouping();
        Snapshot = (PqcSnapshot)result;

        // Update just the affected cohorts before presenting evidence for the final selection.
        static object[] Cells(ReadinessRow row)
        {
            double Share(long count) => count * 100.0 / Math.Max(1, row.Total);
            var reasons = row.UnknownKeyReasons().OrderByDescending(reason => reason.Count);
            return [row.Computer, row.Application, row.Peer, row.Transport, row.Total, Share(row.PqKeys),
                Share(row.PqAuth), Share(row.Complete), Share(row.UnknownKeys),
                row.UnknownKeys == 0 ? EvidenceLabels.NotApplicable :
                    string.Join(", ", reasons.Select(reason => reason.Reason)),
                Share(row.UnknownAuth), row.ClassicalKeys,
                Share(row.Count(ReadinessRow.ChainSignatures, "Post-quantum"))];
        }
        updatingRows = true;
        try
        {
            UpdateRows(grid, Snapshot.Rows.Take(MaximumDisplayedCohorts), row => row.Key, Cells);
        }
        finally { updatingRows = false; }
        ApplyStatusResult(Snapshot.Coverage);
        var total = Snapshot.Total;
        var completed = Snapshot.Rows.Sum(row => row.Complete);
        var failures = Snapshot.Rows.Sum(row => row.Failures);
        var unknownKeys = Snapshot.Rows.Sum(row => row.UnknownKeys);
        var unknownAuth = Snapshot.Rows.Sum(row => row.UnknownAuth);
        var reasons = Snapshot.Rows.SelectMany(row => row.UnknownKeyReasons()).GroupBy(item => item.Reason)
            .Select(group => (Reason: group.Key, Count: group.Sum(item => item.Count))).OrderByDescending(x => x.Count);
        summary.Text = $"{total:N0} Observations · {Snapshot.Rows.Count:N0} Cohorts" +
            string.Concat(reasons.Select(item => $" · {item.Reason} ({item.Count:N0})"));

        // Present key establishment, authentication, and completion as independent evidence dimensions.
        keyEvidence.Set($"PQ / Hybrid: {Percent(Snapshot.Rows.Sum(row => row.PqKeys), total)}",
            $"Unknown: {Percent(unknownKeys, total)} · {unknownKeys:N0}/{total:N0}");
        authEvidence.Set($"Post-Quantum: {Percent(Snapshot.Rows.Sum(row => row.PqAuth), total)}",
            $"Unknown: {Percent(unknownAuth, total)} · {unknownAuth:N0}/{total:N0}");
        completionEvidence.Set($"Completed: {Percent(completed, total)} · Failed: {Percent(failures, total)}",
            $"Unconfirmed / Conflicting: {Percent(total - completed - failures, total)}");
        Status.Text = $"Showing {Math.Min(MaximumDisplayedCohorts, Snapshot.Rows.Count):N0} Cohorts. " +
            "Counts include unmatched endpoint reports; presented chains " +
            "do not establish trust or include every trust anchor.";
        capture.Enabled = Snapshot.Total > 0;
        ShowEvidence(grid.CurrentRow?.Tag as ReadinessRow);
        if (initial || baseline is not null)
            UpdateComparison();
        if (workspace.AutoScrollPosition != position)
            workspace.AutoScrollPosition = new Point(-position.X, -position.Y);
    }

    private static string Percent(long count, long total) =>
        total == 0 ? EvidenceLabels.NotApplicable : $"{count * 100.0 / total:N1}%";

    private void ShowEvidence(ReadinessRow? row)
    {
        if (row is not null && ReferenceEquals(displayed, row))
            return;
        displayed = row;
        if (row is null)
        {
            details.Clear("Select a cohort to inspect evidence counts and gaps.");
            return;
        }
        var grouping = (string)dimension.SelectedItem!;
        var application = grouping.EndsWith("application") ? row.Application : EvidenceLabels.NotApplicable;
        var peer = grouping == "Collector computer" ? EvidenceLabels.NotApplicable : row.Peer;
        var values = new List<ObservationProperty>
        {
            new("Cohort", "Computer", row.Computer), new("Cohort", "Application", application),
            new("Cohort", "Server", peer), new("Cohort", "Transport", row.Transport),
            new("Cohort", "Observations", row.Total.ToString("N0")),
            new("Cohort", "First Observed", CertificateInventory.At(row.FirstUs)),
            new("Cohort", "Last Observed", CertificateInventory.At(row.LastUs))
        };
        foreach (var (key, count) in row.Counts.OrderBy(item => item.Key))
        {
            var separator = key.IndexOf(": ", StringComparison.Ordinal);
            var category = CultureInfo.InvariantCulture.TextInfo.ToTitleCase(key[..separator]);
            var label = EvidenceLabels.Format(key[(separator + 2)..]);
            if (category is not ("Evidence Gaps" or "Evidence Source"))
                label = CultureInfo.InvariantCulture.TextInfo.ToTitleCase(label);
            values.Add(new(category, label, $"{count:N0} ({Percent(count, row.Total)})",
                "Count among observations in this cohort. Unknown evidence is retained in the denominator."));
        }
        var title = string.Join(" · ", new[] { row.Computer, row.Application, row.Peer }.Where(x => x.Length > 0));
        details.Show(row.Key, title, values, summary:
            $"Key Evidence Unknown: {Percent(row.UnknownKeys, row.Total)} · Auth Evidence Unknown: " +
            $"{Percent(row.UnknownAuth, row.Total)}\n" +
            $"PQ / Hybrid Keys: {Percent(row.PqKeys, row.Total)} · PQ Auth: {Percent(row.PqAuth, row.Total)}\n" +
            $"Endpoint Completed: {Percent(row.Complete, row.Total)} · " +
            $"Endpoint Failed: {Percent(row.Failures, row.Total)}");
    }

    private async Task CaptureBaselineAsync()
    {
        if (Snapshot is not { Total: > 0 })
            return;
        using var dialog = new SaveFileDialog
        {
            Filter = "Migration Baseline (*.json)|*.json",
            FileName = "Cipherazzi-baseline.json"
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;
        await SaveBaselineAsync(dialog.FileName);
    }

    internal async Task SaveBaselineAsync(string path)
    {
        if (Snapshot is not { Total: > 0 } snapshot)
            return;
        try
        {
            var candidate = MigrationBaseline.Capture(snapshot, BaselineMinutes);
            Status.Text = "Saving Migration Baseline…";
            await candidate.SaveAsync(path, ClosingToken);
            ApplyBaseline(candidate, "Migration baseline saved.");
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            ArgumentException)
        { if (!IsDisposed) Status.Text = "Baseline could not be saved. " + error.Message; }
        catch (OperationCanceledException) { }
    }

    private async Task LoadBaselineAsync()
    {
        using var dialog = new OpenFileDialog { Filter = "Migration Baseline (*.json)|*.json" };
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;
        await ImportBaselineAsync(dialog.FileName);
    }

    internal async Task ImportBaselineAsync(string path)
    {
        try
        {
            Status.Text = "Loading Migration Baseline…";
            var candidate = await MigrationBaseline.LoadAsync(path, ClosingToken);
            ApplyBaseline(candidate, "Migration baseline loaded.");
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            System.Text.Json.JsonException)
        { if (!IsDisposed) Status.Text = "Baseline could not be loaded. " + error.Message; }
        catch (OperationCanceledException) { }
    }

    private void ApplyBaseline(MigrationBaseline candidate, string message)
    {
        if (IsDisposed || ClosingToken.IsCancellationRequested)
            return;
        baseline = candidate;
        Status.Text = message;
        UpdateComparison();
    }

    private void UpdateComparison()
    {
        if (baseline is null || Snapshot is null)
        {
            if (changes.RowCount > 0)
                changes.Rows.Clear();
            baselineLabel.Text = baseline is null ? "No Baseline Loaded" : "Waiting for Current Observations…";
            changes.SetEmptyState(baseline is null ? "No Baseline Loaded" : "Waiting for Current Observations",
                "Load a saved baseline or capture one from the current readiness observations.",
                "Load Baseline…", () => _ = TrackAsync(LoadBaselineAsync()));
            return;
        }
        try
        {
            var comparison = baseline.Compare(Snapshot, BaselineMinutes, (int)samples.Value);
            UpdateRows(changes, comparison.Take(MaximumDisplayedCohorts), row => row.Key + '\u001f' + row.Change,
                row => [row.Computer, row.Application, row.Peer, row.Change, row.BaselineObservations,
                    row.CurrentObservations, row.BeforePercent?.ToString("N1") ?? EvidenceLabels.NotApplicable,
                    row.AfterPercent?.ToString("N1") ?? EvidenceLabels.NotApplicable]);
            var warning = comparison.Any(change => change.Change.StartsWith("Coverage warning", StringComparison.Ordinal)
                || change.Change == "Endpoint outcome coverage decreased") ? "Check capture coverage. " : "";
            baselineLabel.Text = warning +
                $"Baseline {baseline.CapturedUtc.ToLocalTime():g} · {comparison.Count:N0} Changes · " +
                (baseline.DatabaseId == Snapshot.DatabaseId ? "Same Journal. " : "Different Journal. ") +
                "Traffic composition can affect comparisons; observed changes do not establish an attack.";
            changes.SetEmptyState("No Qualifying Baseline Changes",
                "No cohort met the change and minimum-sample criteria in this time range.");
        }
        catch (InvalidDataException error)
        {
            changes.Rows.Clear();
            baselineLabel.Text = error.Message;
        }
    }

    protected override void ClearResult()
    {
        Snapshot = null;
        grid.Rows.Clear();
        coverage.Rows.Clear();
        changes.Rows.Clear();
        capture.Enabled = false;
        ShowEvidence(null);
        summary.Text = "Readiness is based on observed traffic and reported endpoint results.";
        foreach (var metric in new[] { keyEvidence, authEvidence, completionEvidence })
            metric.Set("—", "Evidence Not Loaded");
        grid.SetEmptyState(Source is null ? "Readiness Needs Observations" : "Loading Readiness…",
            "Connect to a capture journal with cryptographic observations.", Source is null ? "Connect…" : "",
            Source is null ? Connect : null);
        coverage.SetEmptyState("No Capture Coverage Loaded",
            "Capture health is recorded separately from viewer updates.");
        UpdateComparison();
        workspace.AutoScrollPosition = Point.Empty;
    }
}

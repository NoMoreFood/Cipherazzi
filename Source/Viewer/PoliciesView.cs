namespace Cipherazzi.Viewer;

internal sealed class PoliciesView : JournalView
{
    private readonly ListBox list = new()
    {
        Dock = DockStyle.Fill,
        DisplayMember = nameof(CryptoPolicy.Name),
        IntegralHeight = false,
        AccessibleName = "Scoped Cryptographic Policies"
    };
    private readonly PropertyGrid editor = new()
    {
        Dock = DockStyle.Fill,
        ToolbarVisible = false,
        HelpVisible = true,
        PropertySort = PropertySort.Categorized,
        AccessibleName = "Cryptographic Policy Editor"
    };
    private readonly ComboBox window;
    private readonly ResultGrid grid = new() { Name = "PolicyGrid", AccessibleName = "Scoped Policy Results" };
    private readonly ResultGrid examples = new()
    {
        Name = "PolicyExamplesGrid",
        AccessibleName = "Policy Evidence Examples"
    };
    private readonly PropertyInspector details = new();
    private readonly Label note = new()
    {
        AutoSize = true,
        Dock = DockStyle.Fill,
        UseMnemonic = false,
        Text = "Matching protocol policies apply. Missing evidence is separate from observed violations."
    };
    private readonly CommandButton remove = new() { Text = "Re&move", AutoSize = true, Enabled = false };
    private readonly CommandButton apply = new() { Text = "Appl&y Policies", AutoSize = true };
    private readonly List<CryptoPolicy> candidates;
    private List<PolicySummary> results = [];
    private bool fixedRange;
    public event Action<PolicyExample>? ExampleRequested;
    public event Action? PoliciesChanged;
    protected override string ScopeKey => window.SelectedIndex.ToString();

    public PoliciesView(ViewerSettings settings) : base(settings)
    {
        candidates = settings.ScopedPolicies.Select(policy => policy.Clone()).ToList();
        window = WindowChoice();
        var tools = Toolbar();
        tools.Controls.Add(Choice("&Time Range", window, WindowHint));
        var add = new CommandButton { Text = "&Add Policy", AutoSize = true };
        var export = new CommandButton { Text = "&Export Configuration…", AutoSize = true };
        Hints.SetHints(
            (list, "Choose a policy to edit its scope and requirements. Select a property to see its description."),
            (add, "Create a policy with the default requirements. Give each policy a unique name."),
            (remove, "Remove the selected policy from the list. Apply Policies saves the removal."),
            (apply, "Save the edited policies and evaluate enabled policies against matching observations."),
            (export, "Save a configuration file including pending policy edits without applying them to the viewer."));
        tools.Controls.Add(add);
        tools.Controls.Add(remove);
        tools.Controls.Add(apply);
        tools.Controls.Add(export);
        var root = ResultsLayout(4, contentRow: 2);
        root.Controls.Add(tools, 0, 0);
        root.Controls.Add(note, 0, 1);
        root.Controls.Add(Status, 0, 3);
        var split = UiLayout.Split(Orientation.Vertical, new(1200, 600), 428, firstMinimum: 260, secondMinimum: 350);
        var editRoot = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        editRoot.ColumnStyles.Add(new(SizeType.Percent, 100));
        editRoot.RowStyles.Add(new(SizeType.Absolute, 105));
        editRoot.RowStyles.Add(new(SizeType.Percent, 100));
        editRoot.Controls.Add(list, 0, 0);
        editRoot.Controls.Add(editor, 0, 1);
        split.Panel1.Controls.Add(editRoot);
        foreach (var table in new[] { grid, examples })
            ResultGrid.Configure(table);
        foreach (var column in new[]
        {
            Column("Policy", "Policy", 180), Column("Applicable", "Applicable", 100, true),
            Column("Pass", "Pass", 80, true), Column("Violations", "Violations", 100, true),
            Column("Unknown", "Unknown", 95, true)
        })
            grid.Columns.Add(column);
        grid.Columns["Unknown"]!.ToolTipText = "Observations with insufficient evidence to determine compliance.";
        foreach (var column in new[]
        {
            Column("Observation", "Observation ID", 130, true), Column("Computer", "Computer", 140),
            Column("Application", "Application", 230), Column("Peer", "Server", 180),
            Column("Status", "Result", 175), Column("Reasons", "Findings", 500)
        })
            examples.Columns.Add(column);
        ConfigureColumns(grid);
        ConfigureColumns(examples);
        var right = UiLayout.Split(Orientation.Horizontal, new(800, 600), 340);
        var tabs = new WorkspaceTabs { Dock = DockStyle.Fill };
        foreach (var (name, table) in new[] { ("Policy Results", grid), ("Evidence Examples", examples) })
        {
            var tab = new TabPage(name);
            tab.Controls.Add(table);
            tabs.TabPages.Add(tab);
        }
        right.Panel1.Controls.Add(tabs);
        right.Panel2.Controls.Add(details);
        split.Panel2.Controls.Add(right);
        root.Controls.Add(split, 0, 2);
        Controls.Add(root);
        grid.SetEmptyState("Policy Results Need Observations", "Connect to a capture to evaluate the enabled policies.",
            "Connect…", Connect);
        examples.SetEmptyState("Select a Policy Result",
            "Observed violations and insufficient evidence are listed separately.");
        UpdateList();
        list.SelectedIndexChanged += (_, _) => Selection();
        grid.CurrentCellChanged += (_, _) => ResultSelection();
        examples.CurrentCellChanged += (_, _) => ExampleSelection();
        void Edited(int selected)
        {
            UpdateList(selected);
            Status.Text = "Policy edits are pending. Apply Policies to save and evaluate.";
        }
        editor.PropertyValueChanged += (_, _) => Edited(list.SelectedIndex);
        add.Click += (_, _) =>
        {
            if (candidates.Count >= PolicyEvaluator.MaximumPolicies)
                return;
            var number = 1;
            while (candidates.Any(policy => policy.Name == "Policy " + number))
                ++number;
            candidates.Add(new() { Name = "Policy " + number });
            Edited(candidates.Count - 1);
        };
        remove.Click += (_, _) =>
        {
            if (list.SelectedIndex < 0)
                return;
            var index = list.SelectedIndex;
            candidates.RemoveAt(index);
            Edited(Math.Min(index, candidates.Count - 1));
        };
        apply.Click += (_, _) => ApplyPolicies(null);
        export.Click += (_, _) =>
        {
            using var dialog = SettingsDialog.ExportDialog();
            if (dialog.ShowDialog(this) == DialogResult.OK)
                ApplyPolicies(dialog.FileName);
        };
        // Navigate by capture identity even when many observations share a server name.
        Hints.SetHints((examples, "Double-click or press Enter to open the exact observation or endpoint report."));
        void OpenExample(int index)
        {
            if (index >= 0 && examples.Rows[index].Tag is PolicyExample example &&
                (example.EndpointEventId.Length > 0 || example.RunId.Length > 0))
                ExampleRequested?.Invoke(example);
        }
        examples.CellDoubleClick += (_, e) => OpenExample(e.RowIndex);
        examples.KeyDown += (_, e) =>
        {
            if (e.KeyCode != Keys.Enter || examples.CurrentRow is not { } row)
                return;
            e.SuppressKeyPress = true;
            OpenExample(row.Index);
        };
        Selection();
    }

    private void UpdateList(int selected = 0)
    {
        list.BeginUpdate();
        list.Items.Clear();
        list.Items.AddRange(candidates.Cast<object>().ToArray());
        list.EndUpdate();
        list.SelectedIndex = candidates.Count > 0 ? Math.Clamp(selected, 0, candidates.Count - 1) : -1;
    }

    private void Selection()
    {
        editor.SelectedObject = list.SelectedItem;
        remove.Enabled = list.SelectedIndex >= 0;
    }

    private void ApplyPolicies(string? exportPath)
    {
        try
        {
            foreach (var policy in candidates)
                policy.Validate();
            if (candidates.Select(policy => policy.Name).Distinct(
                StringComparer.OrdinalIgnoreCase).Count() != candidates.Count)
                throw new InvalidDataException("Policy names must be unique.");
            var old = Settings.ScopedPolicies;
            Settings.ScopedPolicies = candidates.Select(policy => policy.Clone()).ToList();
            try { Settings.Save(exportPath ?? Settings.PersistencePath); }
            catch { Settings.ScopedPolicies = old; throw; }
            if (exportPath is not null)
            {
                Settings.ScopedPolicies = old;
                Status.Text = "Configuration exported. Pending edits have not been applied.";
                return;
            }
            Reset();
            PoliciesChanged?.Invoke();
        }
        catch (Exception error) when (error is IOException or InvalidDataException or
            UnauthorizedAccessException or ArgumentException)
        { Status.Text = "Policies could not be applied. " + error.Message; }
    }

    protected override Func<DbConnection, CancellationToken, object> PrepareRead(DatabaseSource source, Query query)
    {
        fixedRange = query.HasDateRange;
        return PreparePqcRead(source, query, window, "Client application", includeReadiness: false);
    }

    protected override DateTime NextTimedRefresh(object result) => fixedRange ? DateTime.MaxValue :
        NextWindowExpiry(((PqcSnapshot)result).FirstPolicyUs, WindowMinutes(window));

    internal Query ExportQuery(Query query) => query.HasDateRange ? query :
        query with { FromUs = Since(WindowMinutes(window)) };

    protected override void ApplyResult(object result)
    {
        var snapshot = (PqcSnapshot)result;
        results = snapshot.Policies;
        grid.Rows.Clear();
        foreach (var row in results)
        {
            var index = grid.Rows.Add(row.Name, row.Applicable, row.Pass, row.Violations, row.Insufficient);
            grid.Rows[index].Tag = row;
        }
        Status.Text = $"{snapshot.PolicyObservations:N0} applicable observations · " +
            $"{results.Count:N0} enabled policies · Representative evidence examples are capped at " +
            $"{PqcInsights.MaximumPolicyExamples} per policy.";
        grid.SetEmptyState(results.Count == 0 ? "No Enabled Policies" : "No Policy Observations",
            "Add or enable a policy, or widen the time range to evaluate more observations.");
        ResultSelection();
    }

    private void ResultSelection()
    {
        if (grid.CurrentRow?.Tag is not PolicySummary summary)
            return;
        var properties = new List<ObservationProperty>
        {
            new("Policy", "Name", summary.Name), new("Policy",
                "Applicable Observations", summary.Applicable.ToString("N0")),
            new("Policy", "Pass", summary.Pass.ToString("N0")), new("Policy",
                "Violations", summary.Violations.ToString("N0")),
            new("Policy", "Insufficient Evidence", summary.Insufficient.ToString("N0"))
        };
        properties.AddRange(summary.Issues.OrderByDescending(item => item.Value).Select(item =>
            new ObservationProperty("Findings", item.Key, item.Value.ToString("N0"))));
        details.Show(summary.Name, summary.Name, properties, summary:
            $"Pass: {summary.Pass:N0} · Violations: {summary.Violations:N0} · " +
            $"Insufficient Evidence: {summary.Insufficient:N0}");
        examples.Rows.Clear();
        const int EventIdPrefixLength = 16;
        foreach (var example in summary.Examples)
        {
            var index = examples.Rows.Add(example.EndpointEventId.Length > 0 ?
                example.EndpointEventId[..Math.Min(EventIdPrefixLength, example.EndpointEventId.Length)] : example.Id, example.Computer, example.Application, example.Peer,
                example.Status, example.Reasons);
            examples.Rows[index].Tag = example;
        }
    }

    private void ExampleSelection()
    {
        if (examples.CurrentRow?.Tag is not PolicyExample example)
            return;
        var identity = example.EndpointEventId.Length > 0 ? example.EndpointEventId : example.Id.ToString();
        details.Show(identity, example.EndpointEventId.Length > 0 ? "Endpoint Report" : "Observation " + identity, new()
        {
            new("Policy Evidence", "Evidence ID", identity),
            new("Policy Evidence", "Computer", example.Computer),
                new("Policy Evidence", "Application", example.Application),
            new("Policy Evidence", "Server", example.Peer), new("Policy Evidence", "Result", example.Status),
            new("Policy Evidence", "Findings", example.Reasons)
        });
    }

    protected override void ClearResult()
    {
        results = [];
        grid.Rows.Clear();
        examples.Rows.Clear();
        details.Clear("Select a policy result to inspect findings.");
    }
}

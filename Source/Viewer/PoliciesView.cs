using System.ComponentModel;

namespace Cipherazzi.Viewer;

internal sealed class PoliciesView : JournalView
{
    // Bind shared scope to the policy and TLS requirements to the selected set.
    internal sealed class PolicyEditor(CryptoPolicy policy, TlsRequirements set, PropertyGrid grid) :
        CustomTypeDescriptor
    {
        public CryptoPolicy Policy => policy;
        public TlsRequirements Set => set;
        public PropertyGrid Grid => grid;
        public override object GetPropertyOwner(PropertyDescriptor? descriptor) =>
            descriptor?.ComponentType == typeof(TlsRequirements) ? set : policy;
        public override PropertyDescriptor? GetDefaultProperty() => GetProperties()[nameof(TlsRequirements.MinimumTls)];
        public override PropertyDescriptorCollection GetProperties() => GetProperties(null);
        public override PropertyDescriptorCollection GetProperties(Attribute[]? attributes)
        {
            // Keep protocol settings out of unrelated policies.
            var fields = TypeDescriptor.GetProperties(typeof(CryptoPolicy), attributes).Cast<PropertyDescriptor>()
                .Where(property => property.Category is "Identity" or "Scope" || policy.Protocol switch
                {
                    PolicyProtocol.Tls => false,
                    PolicyProtocol.Identity => property.Category == "Server Identity",
                    PolicyProtocol.Application => property.Category == "Application",
                    PolicyProtocol.Ssh => property.Category == "SSH",
                    PolicyProtocol.Smb => property.Category == "SMB",
                    PolicyProtocol.Ldap => property.Category == "LDAP",
                    PolicyProtocol.OpenVpn => property.Category is "VPN" or "OpenVPN Control",
                    _ => property.Category == "VPN"
                });
            if (policy.Protocol == PolicyProtocol.Tls)
                fields = fields.Concat(TypeDescriptor.GetProperties(typeof(TlsRequirements), attributes)
                    .Cast<PropertyDescriptor>());
            return new(fields.Select(property =>
                policy.TlsAlternatives.Count > 0 && property.Name == nameof(CryptoPolicy.Protocol) ?
                    TypeDescriptor.CreateProperty(typeof(CryptoPolicy), property, ReadOnlyAttribute.Yes,
                        new DescriptionAttribute("Remove extra TLS sets to change the protocol.")) :
                    AlgorithmEditor.Decorate(property)).ToArray(), readOnly: true);
        }
    }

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
        Anchor = AnchorStyles.Left,
        UseMnemonic = false
    };
    private readonly CommandButton remove = new() { Text = "Re&move", AutoSize = true, Enabled = false };
    private readonly CommandButton apply = new() { Text = "Appl&y Policies", AutoSize = true };
    private readonly FlowLayoutPanel setTools = Toolbar();
    private readonly ChoiceBox sets = new() { AccessibleName = "TLS Requirement Set", AutoSize = true };
    private readonly CommandButton addSet = new() { Text = "&New Set", AutoSize = true };
    private readonly CommandButton removeSet = new() { Text = "&Delete Set", AutoSize = true };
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
            (add, "Create a policy requiring TLS 1.2 or later. Give each policy a unique name."),
            (remove, "Remove the selected policy from the list. Apply Policies saves the removal."),
            (sets, "Choose a requirement set to edit. A plus sign allows later TLS versions."),
            (addSet, "Copy this set to define another acceptable combination of TLS requirements."),
            (removeSet, "Remove this combination of TLS requirements from the selected policy."),
            (apply, "Save the edited policies and evaluate enabled policies against matching observations."),
            (export, "Save a configuration file including pending policy edits without applying them to the viewer."));
        tools.Controls.Add(add);
        tools.Controls.Add(remove);
        tools.Controls.Add(apply);
        tools.Controls.Add(export);
        tools.Controls.Add(note);
        var root = ResultsLayout(3, contentRow: 1);
        root.Controls.Add(tools, 0, 0);
        root.Controls.Add(Status, 0, 2);
        var split = UiLayout.Split(Orientation.Vertical, new(1200, 600), 428, firstMinimum: 260, secondMinimum: 350);
        var editRoot = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        editRoot.ColumnStyles.Add(new(SizeType.Percent, 100));
        editRoot.RowStyles.Add(new(SizeType.Absolute));
        editRoot.RowStyles.Add(new(SizeType.AutoSize));
        editRoot.RowStyles.Add(new(SizeType.Percent, 100));
        sets.AutoFitItems();
        setTools.Controls.AddRange([sets, addSet, removeSet]);
        editRoot.Controls.Add(list, 0, 0);
        editRoot.Controls.Add(setTools, 0, 1);
        editRoot.Controls.Add(editor, 0, 2);
        split.Panel1.Controls.Add(editRoot);

        // Leave room for editable rows at compact window sizes and enlarged text scales.
        void FitEditor()
        {
            var available = split.ClientSize.Width - split.Panel2MinSize - split.SplitterWidth;
            var label = TextRenderer.MeasureText("PQ Server Signature", editor.Font).Width + LogicalToDeviceUnits(26);
            if (available > 0)
                split.Panel1MinSize = Math.Min(available, 2 * label + SystemInformation.VerticalScrollBarWidth);
            var rows = Math.Clamp(split.Height / (4 * list.ItemHeight), 1, 4);
            editRoot.RowStyles[0].Height = Math.Clamp(list.Items.Count, 1, rows) * list.ItemHeight +
                list.Margin.Vertical + SystemInformation.BorderSize.Height * 2;
        }
        split.Resize += (_, _) => FitEditor();
        list.FontChanged += (_, _) => FitEditor();
        editor.DpiChangedAfterParent += (_, _) => FitEditor();
        editor.SizeChanged += (_, _) => editor.HelpVisible = editor.Height >= 9 * editor.Font.Height;
        FitEditor();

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
        var right = UiLayout.Split(Orientation.Horizontal, new(800, 600), 360);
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
        root.Controls.Add(split, 0, 1);
        Controls.Add(root);
        grid.SetEmptyState("Policy Results Need Observations", "Connect to a capture to evaluate the enabled policies.",
            "Connect…", Connect);
        examples.SetEmptyState("Select a Policy Result",
            "Observed violations and insufficient evidence are listed separately.");
        list.SelectedIndexChanged += (_, _) =>
        {
            FitEditor();
            Selection();
        };
        grid.CurrentCellChanged += (_, _) => ResultSelection();
        examples.CurrentCellChanged += (_, _) => ExampleSelection();
        void Edited() => Status.Text = "Policy edits are pending. Apply Policies to save and evaluate.";
        sets.SelectedIndexChanged += (_, _) =>
        {
            if (list.SelectedItem is CryptoPolicy policy && sets.SelectedIndex >= 0)
                editor.SelectedObject = new PolicyEditor(policy,
                    policy.TlsSets().ElementAt(sets.SelectedIndex), editor);
        };

        // Refresh only the labels affected by an edit so the selected set stays in view.
        editor.PropertyValueChanged += (_, e) =>
        {
            var property = e.ChangedItem?.PropertyDescriptor?.Name;
            if (property == nameof(CryptoPolicy.Name))
            {
                var index = sets.SelectedIndex;
                list.Items[list.SelectedIndex] = list.SelectedItem!;
                sets.SelectedIndex = index;
            }
            else if (property == nameof(CryptoPolicy.Protocol))
                Selection();
            else if (property is nameof(CryptoPolicy.MinimumTls) or nameof(CryptoPolicy.ExactTls) &&
                list.SelectedItem is CryptoPolicy policy)
            {
                var index = sets.SelectedIndex;
                sets.Items[index] = SetLabel(index, policy.TlsSets().ElementAt(index));
                sets.FitItems();
            }
            Edited();
        };
        addSet.Click += (_, _) =>
        {
            if (list.SelectedItem is not CryptoPolicy policy || sets.SelectedIndex < 0)
                return;
            policy.TlsAlternatives.Add(policy.TlsSets().ElementAt(sets.SelectedIndex).Copy());
            Selection(policy.TlsAlternatives.Count);
            Edited();
        };
        removeSet.Click += (_, _) =>
        {
            if (list.SelectedItem is not CryptoPolicy policy || policy.TlsAlternatives.Count == 0)
                return;
            var index = sets.SelectedIndex;
            if (index == 0)
                policy.TlsAlternatives[0].CopyTo(policy);
            policy.TlsAlternatives.RemoveAt(Math.Max(0, index - 1));
            Selection(Math.Min(index, policy.TlsAlternatives.Count));
            Edited();
        };
        add.Click += (_, _) =>
        {
            if (candidates.Count >= PolicyEvaluator.MaximumPolicies)
                return;
            var number = 1;
            while (candidates.Any(policy => policy.Name == "Policy " + number))
                ++number;
            var policy = new CryptoPolicy { Name = "Policy " + number };
            new TlsRequirements().CopyTo(policy);
            candidates.Add(policy);
            UpdateList(candidates.Count - 1);
            Edited();
        };
        remove.Click += (_, _) =>
        {
            if (list.SelectedIndex < 0)
                return;
            var index = list.SelectedIndex;
            candidates.RemoveAt(index);
            UpdateList(Math.Min(index, candidates.Count - 1));
            Edited();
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
        UpdateList();
    }

    private void UpdateList(int selected = 0)
    {
        list.BeginUpdate();
        list.Items.Clear();
        list.Items.AddRange(candidates.Cast<object>().ToArray());
        list.EndUpdate();
        if (candidates.Count == 0)
            Selection();
        else
            list.SelectedIndex = Math.Clamp(selected, 0, candidates.Count - 1);
    }

    private static string SetLabel(int index, TlsRequirements set) => $"Set {index + 1} · {set.VersionLabel()}";

    private void Selection(int setIndex = 0)
    {
        remove.Enabled = list.SelectedIndex >= 0;
        sets.Items.Clear();
        if (list.SelectedItem is not CryptoPolicy { Protocol: PolicyProtocol.Tls } policy)
        {
            setTools.Visible = false;
            note.Text = "Matching protocol policies apply. Missing evidence is separate from observed violations.";
            editor.SelectedObject = list.SelectedItem is CryptoPolicy other ?
                new PolicyEditor(other, other, editor) : null;
            return;
        }

        // Present the negotiated version alongside the same set number used in findings.
        note.Text = "All checks in one set must pass. All sets share the same scope.";
        foreach (var (index, set) in policy.TlsSets().Index())
            sets.Items.Add(SetLabel(index, set));
        sets.FitItems();
        sets.SelectedIndex = setIndex;
        addSet.Enabled = sets.Items.Count < CryptoPolicy.MaximumTlsSets;
        removeSet.Visible = sets.Items.Count > 1;
        setTools.Visible = true;
        editor.Refresh();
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
            $"{results.Count:N0} enabled {(results.Count == 1 ? "policy" : "policies")} · " +
            $"Up to {PqcInsights.MaximumPolicyExamples} examples per policy";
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

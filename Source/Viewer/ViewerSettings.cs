using System.Xml.Linq;

namespace Cipherazzi.Viewer;

internal sealed record ColumnSetting(string Name, bool Visible, int Width)
{
    public XElement ToXml() => new("column", new XAttribute("name", Name), new XAttribute("visible", Visible),
        new XAttribute("width", Width));
}

internal sealed record NamedColumnView(string Name, List<ColumnSetting> Columns);
internal sealed record ColumnViewSet(string Selected, List<NamedColumnView> Saved);

internal sealed class ViewerSettings
{
    public const string DefaultsFileName = "Cipherazzi.Viewer.config";
    public const int DefaultPollMilliseconds = 250;
    public const int MinimumPollMilliseconds = 100;
    public const int MaximumPollMilliseconds = 10000;
    public const int PollStepMilliseconds = 50;
    public const int PageSizeStep = 50;
    public const int DefaultAnalyticsMinutes = 1440;
    public const int DefaultAnalyticsRefreshSeconds = 5;
    public const int MinimumAnalyticsRefreshSeconds = 2;
    public const int MaximumAnalyticsRefreshSeconds = 300;
    public const int DefaultTopGroups = 20;
    public const int MinimumColumnWidth = 60;
    public const int DefaultColumnWidth = 120;
    public const int MaximumColumnWidth = 2000;
    public const int MinimumDhBits = 512;
    public const int MaximumDhBits = 16384;
    public const int MaximumSavedSearches = 64;
    public const int DefaultBaselineMinimumSamples = 5;
    public const int MinimumBaselineSamples = 1;
    public const int MaximumBaselineSamples = 1000000;
    private const int MaximumGridNameLength = 128;
    private const int MaximumGridColumns = 64;
    private const int MaximumViewGrids = 32;

    private static readonly string[] DefaultColumnOrder =
        ["Peer", "Findings", "Confirmation", "Tls", "Process", "GroupClass", "Time"];
    public string Theme { get; set; } = "System";
    public bool Live { get; set; } = true;
    public bool ShowHttp { get; set; } = true;
    public bool ShowLoopback { get; set; } = true;
    public int PollMilliseconds { get; set; } = DefaultPollMilliseconds;
    public int PageSize { get; set; } = Database.PageSize;
    public int AnalyticsMinutes { get; set; } = DefaultAnalyticsMinutes;
    public int AnalyticsRefreshSeconds { get; set; } = DefaultAnalyticsRefreshSeconds;
    public int TopGroups { get; set; } = DefaultTopGroups;
    public FindingPolicy Policy { get; set; } = new();
    public List<CryptoPolicy> ScopedPolicies { get; set; } = [new()];
    public int BaselineMinimumSamples { get; set; } = DefaultBaselineMinimumSamples;
    public List<SavedSearch> SavedSearches { get; set; } = [];
    public Dictionary<string, List<ColumnSetting>> ViewColumns { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, ColumnViewSet> ColumnViewSets { get; set; } = new(StringComparer.Ordinal);
    public List<ColumnSetting> Columns { get; set; } =
        ColumnDefinitions.All.OrderBy(column => Array.IndexOf(DefaultColumnOrder, column.Name) is >= 0 and var index ?
            index : int.MaxValue).Select(column =>
                new ColumnSetting(column.Name, column.Visible, column.Width)).ToList();
    public string? Warning { get; private set; }
    public string PersistencePath { get; init; } = UserPath;
    public static string UserPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Cipherazzi", "Viewer.config");

    public CryptoPolicy[] SnapshotPolicies() => ScopedPolicies.Select(policy => policy.Clone()).ToArray();

    public static ViewerSettings Load(string? explicitPath = null)
    {
        var settings = new ViewerSettings();
        var defaults = explicitPath ?? Path.Combine(AppContext.BaseDirectory, DefaultsFileName);
        foreach (var path in explicitPath is null ? new[] { defaults, UserPath } : new[] { defaults })
        {
            if (!File.Exists(path))
            {
                if (explicitPath is not null)
                    settings.Warning = "The specified configuration file does not exist; built-in defaults are active.";
                continue;
            }
            try { settings.Read(path); }
            catch (Exception error) when (error is IOException or System.Xml.XmlException or FormatException or
                ArgumentException or UnauthorizedAccessException or InvalidDataException or OverflowException)
            {
                settings.Warning = $"Configuration could not be loaded: {Path.GetFileName(path)}. {error.Message} " +
                    "The last valid settings are active.";
            }
        }
        return settings;
    }

    private void Read(string path)
    {
        // Validate a complete candidate before replacing active settings.
        var root = ConfigurationXml.ReadRoot(path);
        if (root?.Name != "cipherazzi")
            throw new InvalidDataException("Expected a cipherazzi configuration element.");
        void Content(XElement element, string[] attributes, string[] children, bool repeated = false)
        {
            if (ConfigurationXml.HasUnexpectedContent(element, attributes, children) ||
                !repeated && element.Elements().GroupBy(child => child.Name).Any(group => group.Count() > 1))
                throw new InvalidDataException("Configuration contains an unknown, duplicate, or misplaced setting.");
        }
        Content(root, [], ["viewer", "findings", "policies", "savedSearches"]);
        var view = root.Element("viewer") ?? throw new InvalidDataException("Missing viewer settings.");
        Content(view, ["theme", "live", "showHttp", "showLoopback", "pollMilliseconds", "pageSize",
            "analyticsMinutes", "analyticsRefreshSeconds", "topGroups", "baselineMinimumSamples"],
            ["columns", "investigationColumns", "columnViews"]);
        int Number(XElement element, string name, int fallback, int min, int max)
        {
            var value = (int?)element.Attribute(name) ?? fallback;
            if (value < min || value > max)
                throw new InvalidDataException($"{name} must be between {min} and {max}.");
            return value;
        }
        var theme = (string?)view.Attribute("theme") ?? Theme;
        if (theme is not ("System" or "Light" or "Dark"))
            throw new InvalidDataException("Theme must be System, Light, or Dark.");
        var poll = Number(view, "pollMilliseconds", PollMilliseconds, MinimumPollMilliseconds, MaximumPollMilliseconds);
        var page = Number(view, "pageSize", PageSize, Database.MinimumPageSize, Database.MaximumPageSize);
        var minutes = Number(view, "analyticsMinutes", AnalyticsMinutes, 0, MigrationBaseline.MaximumWindowMinutes);
        var refresh = Number(view, "analyticsRefreshSeconds", AnalyticsRefreshSeconds,
            MinimumAnalyticsRefreshSeconds, MaximumAnalyticsRefreshSeconds);
        var top = Number(view, "topGroups", TopGroups, Insights.MinimumTopGroups, Insights.MaximumTopGroups);
        var live = (bool?)view.Attribute("live") ?? Live;
        var showHttp = (bool?)view.Attribute("showHttp") ?? ShowHttp;
        var showLoopback = (bool?)view.Attribute("showLoopback") ?? ShowLoopback;
        List<ColumnSetting> ReadColumns(XElement parent, bool mainGrid)
        {
            var result = new List<ColumnSetting>();
            foreach (var column in parent.Elements("column"))
            {
                Content(column, ["name", "visible", "width"], []);
                var name = (string?)column.Attribute("name") ?? "";
                var visible = true;
                var width = DefaultColumnWidth;
                if (mainGrid)
                {
                    var definition = ColumnDefinitions.All.SingleOrDefault(item => item.Name == name) ??
                        throw new InvalidDataException($"Unknown column: {name}");
                    if (result.Any(item => item.Name == name))
                        throw new InvalidDataException($"Duplicate column: {name}");
                    visible = definition.Visible;
                    width = definition.Width;
                }
                result.Add(new(name, (bool?)column.Attribute("visible") ?? visible,
                    Number(column, "width", width, MinimumColumnWidth, MaximumColumnWidth)));
            }
            return result;
        }

        var columns = Columns.ToList();
        if (view.Element("columns") is { } list)
        {
            Content(list, [], ["column"], repeated: true);
            columns = ReadColumns(list, mainGrid: true);
            foreach (var definition in ColumnDefinitions.All.Where(item => columns.All(c => c.Name != item.Name)))
                columns.Add(new(definition.Name, false, definition.Width));
            if (columns.All(column => !column.Visible))
                throw new InvalidDataException("At least one column must be visible.");
        }
        var policy = Policy;
        if (root.Element("findings") is { } findings)
        {
            Content(findings, ["minimumTls", "minimumDhBits", "warnMissingEms"], []);
            policy = new(Number(findings, "minimumTls", policy.MinimumTls,
                    CryptoPolicy.Ssl30Version, CryptoPolicy.Tls13Version),
                Number(findings, "minimumDhBits", policy.MinimumDhBits, MinimumDhBits, MaximumDhBits),
                (bool?)findings.Attribute("warnMissingEms") ?? policy.WarnMissingEms);
        }
        var scoped = ScopedPolicies;
        if (root.Element("policies") is { } policies)
        {
            Content(policies, [], ["policy"], repeated: true);
            scoped = policies.Elements("policy").Select(CryptoPolicy.FromXml).ToList();
            PolicyEvaluator.ValidateNames(scoped.Select(policy => policy.Name));
        }
        var searches = SavedSearches;
        if (root.Element("savedSearches") is { } saved)
        {
            Content(saved, [], ["search"], repeated: true);
            searches = saved.Elements("search").Select(SavedSearch.FromXml).ToList();
        }
        if (searches.Count > MaximumSavedSearches || searches.Select(item => item.Target + "\0" +
            item.Name.ToUpperInvariant()).Distinct().Count() != searches.Count)
            throw new InvalidDataException(
                $"Saved search names must be unique in each scope; at most {MaximumSavedSearches} are supported.");
        var samples = Number(view, "baselineMinimumSamples", BaselineMinimumSamples,
            MinimumBaselineSamples, MaximumBaselineSamples);
        var viewColumns = ViewColumns.ToDictionary(item => item.Key,
            item => item.Value.ToList(), StringComparer.Ordinal);
        if (view.Element("investigationColumns") is { } investigation)
        {
            Content(investigation, [], ["grid"], repeated: true);
            foreach (var table in investigation.Elements("grid"))
            {
                Content(table, ["name"], ["column"], repeated: true);
                var name = (string?)table.Attribute("name") ?? "";
                var definitions = ReadColumns(table, mainGrid: false);
                if (name.Length is 0 or > MaximumGridNameLength || definitions.Count is 0 or > MaximumGridColumns ||
                    definitions.Any(column => column.Name.Length is 0 or > MaximumGridNameLength) ||
                    definitions.Select(column => column.Name).Distinct().Count() != definitions.Count ||
                    definitions.All(column => !column.Visible) ||
                        (viewColumns.Count >= MaximumViewGrids && !viewColumns.ContainsKey(name)))
                    throw new InvalidDataException("Investigation column settings are invalid.");
                viewColumns[name] = definitions;
            }
        }
        // Named layouts retain only visible columns, in display order and device-independent widths.
        var viewSets = new Dictionary<string, ColumnViewSet>(ColumnViewSets, StringComparer.Ordinal);
        if (view.Element("columnViews") is { } layouts)
        {
            Content(layouts, [], ["grid"], repeated: true);
            viewSets.Clear();
            foreach (var table in layouts.Elements("grid"))
            {
                Content(table, ["name", "selected"], ["view"], repeated: true);
                var name = (string?)table.Attribute("name") ?? "";
                var selected = (string?)table.Attribute("selected") ?? "";
                var savedViews = new List<NamedColumnView>();
                foreach (var layout in table.Elements("view"))
                {
                    Content(layout, ["name"], ["column"], repeated: true);
                    var title = (string?)layout.Attribute("name") ?? "";
                    ColumnViews.ValidateName(name, title, savedViews);
                    var entries = ReadColumns(layout, mainGrid: name == "ConnectionsGrid");
                    if (entries.Count == 0 || entries.Count > ColumnDefinitions.All.Length ||
                        entries.Any(item => !item.Visible || item.Name.Length is 0 or > MaximumGridNameLength) ||
                        entries.Select(item => item.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() !=
                            entries.Count)
                        throw new InvalidDataException("A saved view contains invalid columns.");
                    savedViews.Add(new(title, entries));
                }
                if (name.Length is 0 or > MaximumGridNameLength || selected.Length > ColumnViews.MaximumNameLength ||
                    viewSets.Count >= MaximumViewGrids || !viewSets.TryAdd(name, new(selected, savedViews)))
                    throw new InvalidDataException("Invalid or duplicate column view settings.");
            }
        }
        Theme = theme;
        Live = live;
        ShowHttp = showHttp;
        ShowLoopback = showLoopback;
        PollMilliseconds = poll;
        PageSize = page;
        AnalyticsMinutes = minutes;
        AnalyticsRefreshSeconds = refresh;
        TopGroups = top;
        Policy = policy;
        ScopedPolicies = scoped;
        BaselineMinimumSamples = samples;
        SavedSearches = searches;
        Columns = columns;
        ViewColumns = viewColumns;
        ColumnViewSets = viewSets;
    }

    public ViewerSettings Copy()
    {
        var copy = (ViewerSettings)MemberwiseClone();
        copy.ColumnViewSets = new(ColumnViewSets, StringComparer.Ordinal);
        copy.ViewColumns = new(ViewColumns, StringComparer.Ordinal);
        return copy;
    }

    public void Save(string path)
    {
        var document = new XDocument(new XElement("cipherazzi",
            new XElement("viewer", new XAttribute("theme", Theme), new XAttribute("live", Live),
                new XAttribute("showHttp", ShowHttp), new XAttribute("showLoopback", ShowLoopback),
                new XAttribute("pollMilliseconds", PollMilliseconds), new XAttribute("pageSize", PageSize),
                new XAttribute("analyticsMinutes", AnalyticsMinutes),
                new XAttribute("analyticsRefreshSeconds", AnalyticsRefreshSeconds),
                new XAttribute("topGroups", TopGroups),
                new XAttribute("baselineMinimumSamples", BaselineMinimumSamples),
                new XElement("columns", Columns.Select(column => column.ToXml())),
                new XElement("investigationColumns", ViewColumns.Select(table => new XElement("grid",
                    new XAttribute("name", table.Key), table.Value.Select(column => column.ToXml())))),
                new XElement("columnViews", ColumnViewSets.Select(table => new XElement("grid",
                    new XAttribute("name", table.Key), new XAttribute("selected", table.Value.Selected),
                    table.Value.Saved.Select(layout => new XElement("view", new XAttribute("name", layout.Name),
                        layout.Columns.Select(column => column.ToXml()))))))),
            new XElement("findings", new XAttribute("minimumTls", Policy.MinimumTls),
                new XAttribute("minimumDhBits", Policy.MinimumDhBits),
                new XAttribute("warnMissingEms", Policy.WarnMissingEms)),
            new XElement("policies", ScopedPolicies.Select(policy => policy.ToXml())),
            new XElement("savedSearches", SavedSearches.Select(search => search.ToXml()))));
        var target = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        ExportFile.Write(target, stream =>
        {
            document.Save(stream);
            ConfigurationXml.CheckSize(stream);
        });
    }
}

internal sealed class SettingsDialog : Form
{
    internal static SaveFileDialog ExportDialog() => new()
    {
        Filter = "Configuration (*.config)|*.config",
        FileName = ViewerSettings.DefaultsFileName,
        OverwritePrompt = true
    };

    private sealed record Item(ColumnSetting Setting, string Caption)
    {
        public override string ToString() => Caption;
    }

    private sealed class ColumnList : CheckedListBox
    {
        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            // The selected drawing flag overrides both supplied colors with the system highlight palette.
            if (UiTheme.Dark && (e.State & DrawItemState.Selected) != 0)
                e = new DrawItemEventArgs(e.Graphics, e.Font, e.Bounds, e.Index,
                    e.State & ~DrawItemState.Selected, UiTheme.Foreground, UiTheme.Selection);
            base.OnDrawItem(e);
        }
    }

    public SettingsDialog(ViewerSettings settings, DataGridView grid, ColumnViews? editor = null,
        string? editName = null)
    {
        var mode = editName switch { null => "Choose Columns", "" => "Save View As", _ => "Edit View" };
        Text = editor is null ? "Display Options" : $"{mode} — {editor.Title}";
        Font = grid.Font;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(UiTheme.DefaultDpi, UiTheme.DefaultDpi);
        ClientSize = editor is null ? new Size(650, 650) : new Size(590, 510);
        MinimumSize = editor is null ? new Size(570, 620) : new Size(490, 360);
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = MaximizeBox = false;
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(10),
            ColumnCount = 2,
            RowCount = 7
        };
        root.StretchColumns(0);
        root.StretchRow(4);
        var controls = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        var theme = new ChoiceBox
        {
            AutoSize = true,
            AccessibleName = "Theme"
        };
        theme.Items.AddRange(["System", "Light", "Dark"]);
        theme.SelectedItem = settings.Theme;
        var poll = new NumericUpDown
        {
            Minimum = ViewerSettings.MinimumPollMilliseconds,
            Maximum = ViewerSettings.MaximumPollMilliseconds,
            Increment = ViewerSettings.PollStepMilliseconds,
            Value = settings.PollMilliseconds,
            AutoSize = true,
            AccessibleName = "Refresh Milliseconds"
        };
        var page = new NumericUpDown
        {
            Minimum = Database.MinimumPageSize,
            Maximum = Database.MaximumPageSize,
            Increment = ViewerSettings.PageSizeStep,
            Value = settings.PageSize,
            AutoSize = true,
            AccessibleName = "Rows per Page"
        };
        void AddField(string caption, Control control)
        {
            var field = new TableLayoutPanel
            {
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                ColumnCount = 2,
                RowCount = 1,
                Margin = new Padding(0, 0, 8, 2)
            };
            field.ColumnStyles.Add(new(SizeType.AutoSize));
            field.ColumnStyles.Add(new(SizeType.AutoSize));
            field.RowStyles.Add(new(SizeType.AutoSize));
            field.Controls.Add(new Label
            {
                Text = caption,
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Margin = new Padding(3, 3, 6, 3)
            }, 0, 0);
            control.Anchor = AnchorStyles.Left;
            field.Controls.Add(control, 1, 0);
            controls.Controls.Add(field);
        }
        AddField("&Theme", theme);
        AddField("&Refresh (ms)", poll);
        AddField("Ro&ws / Page", page);
        controls.Visible = editor is null;
        root.Controls.Add(controls, 0, 0);
        root.SetColumnSpan(controls, 2);

        // Traffic visibility applies to every investigation view and its exported results.
        var traffic = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = true };
        var showHttp = new CheckBox
        {
            Text = "Show &HTTP Traffic",
            AutoSize = true,
            Checked = settings.ShowHttp,
            AccessibleName = "Show HTTP Traffic"
        };
        var showLoopback = new CheckBox
        {
            Text = "Show &Loopback Traffic",
            AutoSize = true,
            Checked = settings.ShowLoopback,
            AccessibleName = "Show Loopback Traffic"
        };
        traffic.Controls.AddRange([showHttp, showLoopback]);
        traffic.Visible = editor is null;
        root.Controls.Add(traffic, 0, 1);
        root.SetColumnSpan(traffic, 2);
        var help = new Label
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            Margin = new Padding(3, 6, 3, 6),
            Text = "Displayed columns and order. Column widths are adjustable in the results grid."
        };
        root.Controls.Add(help, 0, 2);
        root.SetColumnSpan(help, 2);
        var list = new ColumnList
        {
            Dock = DockStyle.Fill,
            CheckOnClick = true,
            IntegralHeight = false,
            HorizontalScrollbar = true,
            AccessibleName = "Displayed Columns"
        };
        Item Describe(ColumnSetting column)
        {
            var caption = grid.Columns[column.Name]!.HeaderText;
            if (grid.Name == "ConnectionsGrid")
                caption += "  [" + ColumnDefinitions.All.Single(item => item.Name == column.Name).Category + "]";
            return new(column, caption);
        }
        var initial = editor?.CurrentColumns() ?? ColumnViews.Capture(grid);
        var columns = initial.Select(Describe).ToList();
        var viewName = editName is null ? null : new InputTextBox
        {
            Dock = DockStyle.Fill,
            AccessibleName = "View Name",
            MaxLength = ColumnViews.MaximumNameLength,
            PlaceholderText = "Name This View",
            Text = editName
        };
        var find = new InputTextBox
        {
            Dock = DockStyle.Fill,
            PlaceholderText = grid.Name == "ConnectionsGrid" ? "Column Name or Category" : "Column Name",
            AccessibleName = "Find Columns"
        };
        var search = new TableLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            Margin = new Padding(0, 0, 0, 6)
        };
        search.StretchColumns(1);
        void AddInput(string caption, InputTextBox input, int row)
        {
            search.Controls.Add(new Label { Text = caption, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
            search.Controls.Add(input, 1, row);
        }
        if (viewName is not null)
            AddInput("View &Name", viewName, 0);
        AddInput("&Find Columns", find, viewName is null ? 0 : 1);
        root.Controls.Add(search, 0, 3);
        root.SetColumnSpan(search, 2);
        root.Controls.Add(list, 0, 4);
        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false
        };
        void Move(int offset)
        {
            var index = columns.FindIndex(item => item.Setting.Name == (list.SelectedItem as Item)?.Setting.Name);
            var next = index + offset;
            if (find.Text.Length > 0 || index < 0 || next < 0 || next >= columns.Count)
                return;
            var item = columns[index];
            columns.RemoveAt(index);
            columns.Insert(next, item);
            Populate(item.Setting.Name);
        }
        var up = new CommandButton { Text = "Move &Up", AutoSize = true };
        var down = new CommandButton { Text = "Move &Down", AutoSize = true };
        var reset = new CommandButton { Text = "Reset &Columns", AutoSize = true };
        void UpdateSelection()
        {
            up.Enabled = find.Text.Length == 0 && list.SelectedIndex > 0;
            down.Enabled = find.Text.Length == 0 && list.SelectedIndex >= 0 &&
                list.SelectedIndex < list.Items.Count - 1;
        }
        var populating = false;
        void Populate(string? selected = null)
        {
            populating = true;
            list.BeginUpdate();
            list.Items.Clear();
            foreach (var item in columns.Where(item => item.ToString().Contains(find.Text.Trim(),
                StringComparison.OrdinalIgnoreCase)))
            {
                var index = list.Items.Add(item, item.Setting.Visible);
                if (item.Setting.Name == selected)
                    list.SelectedIndex = index;
            }
            if (list.SelectedIndex < 0 && list.Items.Count > 0)
                list.SelectedIndex = 0;
            list.EndUpdate();
            populating = false;
            UpdateSelection();
            help.Text = find.Text.Length > 0 ?
                $"{list.Items.Count:N0} matching columns. Clear the search to change column order." :
                editor is not null && editName is null ?
                    "Apply saves this layout as My Columns. Drag table headers to adjust widths." :
                    "Choose displayed columns. Drag headers or use Move Up / Down to change their order.";
            if (grid.Name == "ReadinessGrid")
                help.Text += " Group By controls when the application and server columns appear.";
        }
        list.ItemCheck += (_, e) =>
        {
            if (populating || list.Items[e.Index] is not Item item)
                return;
            var index = columns.FindIndex(column => column.Setting.Name == item.Setting.Name);
            columns[index] = item with { Setting = item.Setting with { Visible = e.NewValue == CheckState.Checked } };
        };
        find.TextChanged += (_, _) => Populate();
        list.SelectedIndexChanged += (_, _) => UpdateSelection();
        up.Click += (_, _) => Move(-1);
        down.Click += (_, _) => Move(1);
        reset.Click += (_, _) =>
        {
            columns = (editor?.Defaults ?? new ViewerSettings().Columns).Select(Describe).ToList();
            find.Clear();
            Populate();
        };
        buttons.Controls.AddRange([up, down, reset]);
        root.Controls.Add(buttons, 1, 4);
        Populate();
        var remember = new CheckBox
        {
            Text = "&Save as User Defaults",
            Checked = true,
            AutoSize = true,
            Margin = new Padding(3, 6, 3, 6)
        };
        root.Controls.Add(remember, 0, 5);
        remember.Visible = editor is null;
        var apply = new CommandButton { Text = editName is null ? "&Apply" : "&Save View", AutoSize = true };
        var export = new CommandButton { Text = "&Export Defaults…", AutoSize = true };
        export.Visible = editor is null;
        var actions = UiLayout.DialogButtons(out var cancel, export, apply);
        root.Controls.Add(actions, 0, 6);
        root.SetColumnSpan(actions, 2);
        List<ColumnSetting>? Selection()
        {
            if (columns.All(item => !item.Setting.Visible))
            {
                MessageBox.Show(this, "At least one displayed column is required.", Text);
                return null;
            }
            return columns.Select(item => item.Setting).ToList();
        }
        ViewerSettings Candidate(List<ColumnSetting> chosen)
        {
            var candidate = settings.Copy();
            candidate.Theme = theme.Text;
            candidate.PollMilliseconds = (int)poll.Value;
            candidate.PageSize = (int)page.Value;
            candidate.ShowHttp = showHttp.Checked;
            candidate.ShowLoopback = showLoopback.Checked;
            if (!candidate.ColumnViewSets.TryGetValue(grid.Name, out var current) ||
                current.Selected.Length == 0 || !initial.SequenceEqual(chosen))
            {
                candidate.Columns = chosen;
                if (candidate.ColumnViewSets.TryGetValue(grid.Name, out var selected))
                    candidate.ColumnViewSets[grid.Name] = selected with { Selected = "" };
            }
            return candidate;
        }
        apply.Click += (_, _) =>
        {
            if (Selection() is not { } chosen)
                return;
            try
            {
                if (editor is not null)
                {
                    editor.Save(viewName?.Text.Trim() ?? "", editName, chosen);
                    DialogResult = DialogResult.OK;
                    return;
                }
                var candidate = Candidate(chosen);
                if (remember.Checked)
                    candidate.Save(settings.PersistencePath);
                settings.Theme = candidate.Theme;
                settings.ShowHttp = candidate.ShowHttp;
                settings.ShowLoopback = candidate.ShowLoopback;
                settings.PollMilliseconds = candidate.PollMilliseconds;
                settings.PageSize = candidate.PageSize;
                settings.Columns = candidate.Columns;
                settings.ColumnViewSets = candidate.ColumnViewSets;
                DialogResult = DialogResult.OK;
            }
            catch (Exception error) when (error is IOException or InvalidDataException or
                UnauthorizedAccessException or ArgumentException)
            {
                MessageBox.Show(this, "Settings could not be saved. " + error.Message, Text);
            }
        };
        export.Click += (_, _) =>
        {
            if (Selection() is not { } chosen)
                return;
            var candidate = Candidate(chosen);
            using var dialog = SettingsDialog.ExportDialog();
            if (dialog.ShowDialog(this) != DialogResult.OK)
                return;
            try { candidate.Save(dialog.FileName); }
            catch (Exception error) when (error is IOException or InvalidDataException or
                UnauthorizedAccessException or ArgumentException)
            {
                MessageBox.Show(this, "Defaults could not be exported. " + error.Message, Text);
            }
        };
        AcceptButton = apply;
        CancelButton = cancel;
        Controls.Add(root);
        UiTheme.Apply(this, settings.Theme);

        // Keep each option with its label and align column commands at every text and DPI scale.
        void UpdateTextMetrics()
        {
            if (editor is null)
            {
                var padding = SystemInformation.VerticalScrollBarWidth + 12 * DeviceDpi / UiTheme.DefaultDpi;
                theme.FitItems(padding);
                poll.Width = TextRenderer.MeasureText("10000", Font).Width + padding;
                page.Width = TextRenderer.MeasureText("2000", Font).Width + padding;
            }
            foreach (var button in new[] { up, down, reset })
                button.MinimumSize = Size.Empty;
            var width = new[] { up, down, reset }.Max(button => button.GetPreferredSize(Size.Empty).Width);
            foreach (var button in new[] { up, down, reset })
                button.MinimumSize = new Size(width, 0);
        }

        // Reserve enough height for the full command stack after labels wrap at the current width.
        var sizing = false;
        void UpdateMinimumHeight()
        {
            if (sizing || !IsHandleCreated || root.GetRowHeights() is not { Length: 7 } heights)
                return;
            sizing = true;
            try
            {
                var commandHeight = buttons.GetPreferredSize(Size.Empty).Height + buttons.Margin.Vertical;
                var listHeight = list.ItemHeight * 4 + list.Margin.Vertical;
                var required = ClientSize.Height - heights[4] + Math.Max(commandHeight, listHeight);
                MinimumSize = new(MinimumSize.Width, required + Height - ClientSize.Height);
            }
            finally { sizing = false; }
        }
        root.Layout += (_, _) => UpdateMinimumHeight();
        Shown += (_, _) => UpdateMinimumHeight();
        UiLayout.TrackTextMetrics(this, UpdateTextMetrics);
    }
}

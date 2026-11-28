using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

namespace Cipherazzi.Viewer;

internal sealed partial class MainForm : Form
{
    private readonly Icon applicationIcon = new(typeof(MainForm), "Cipherazzi.ico");
    private readonly ResultGrid grid = new();
    private readonly InputTextBox search = new();
    private readonly ChoiceBox protocol = new() { AutoSize = true };
    private readonly CheckBox incomplete = new() { Text = "Partial e&xchanges", AutoSize = true };
    private readonly CheckBox live = new() { Text = "&Live", Checked = true, AutoSize = true, Visible = false };
    private readonly CommandButton refresh = new() { Text = "&Refresh", AutoSize = true, Visible = false };
    private readonly CommandButton health = new() { Text = "Capture &health", AutoSize = true, Visible = false };
    private readonly CommandButton filterDialog = new()
    {
        Text = "&Filters…",
        AutoSize = true,
        AccessibleName = "Dates, field filters, and saved searches"
    };
    private readonly CommandButton report = new()
    {
        Text = "&Bulk export…",
        AutoSize = true,
        Visible = false,
        AccessibleName = "Export matching evidence"
    };
    private Query connectionScope = new("", "", false, PageCursor.Newest);
    private Query endpointScope = new("", "", false, PageCursor.Newest);
    private readonly CommandButton collect = new()
    {
        Text = "La&unch collector…",
        AutoSize = true,
        AccessibleName = "Start the collector"
    };
    private const int CollectorPollMilliseconds = 3000;
    private const int FilterDebounceMilliseconds = 350;
    private const int JournalDebounceMilliseconds = 75;
    private const int JournalCreationTimeoutSeconds = 30;
    private const int JournalCreationPollMilliseconds = 250;
    private const int JournalSettleDelayMilliseconds = 1000;
    private const int CollectorExitPollMilliseconds = 500;
    private const long HttpSpyCorrelationBeforeUs = 5 * DatabaseSource.MicrosecondsPerSecond;
    private const long HttpSpyCorrelationAfterUs = DatabaseSource.MicrosecondsPerSecond;

    private readonly System.Windows.Forms.Timer collectorTimer = new() { Interval = CollectorPollMilliseconds };
    private CancellationTokenSource? exportCancellation;
    private bool exportingHar;
    private readonly TableLayoutPanel filters;
    private readonly TableLayoutPanel navigation;
    private readonly CommandButton previous = new() { Text = "&Newer", AutoSize = true, Enabled = false };
    private readonly CommandButton next = new() { Text = "Ol&der", AutoSize = true, Enabled = false };
    private readonly Label pageLabel = new()
    {
        AutoSize = true,
        Text = "No database connected",
        Anchor = AnchorStyles.Left,
        UseMnemonic = false
    };
    private readonly Label databaseLabel = new() { AutoEllipsis = true, Dock = DockStyle.Fill, UseMnemonic = false };
    private readonly PropertyInspector details = new();
    private readonly ToolTip hints = new() { AutoPopDelay = UiTheme.ToolTipAutoPopDelayMs };
    private readonly ViewerSettings settings;
    private readonly WorkspaceTabs tabs = new()
    {
        Dock = DockStyle.Fill,
        AccessibleName = "Workspace views",
        ShowToolTips = true
    };
    private readonly List<InvestigationView> views = [];
    private CancellationTokenSource? detailCancellation;
    private string detailKey = "";
    private List<ObservationProperty> certificateProperties = [];
    private readonly Label status = new()
    {
        Dock = DockStyle.Bottom,
        AutoEllipsis = true,
        Height = 24,
        TextAlign = ContentAlignment.MiddleLeft,
        Padding = new Padding(8, 0, 8, 0),
        UseMnemonic = false
    };
    private readonly System.Windows.Forms.Timer timer = new() { Interval = ViewerSettings.DefaultPollMilliseconds };
    private readonly System.Windows.Forms.Timer debounce = new() { Interval = FilterDebounceMilliseconds };
    private readonly PageNavigator<PageCursor> pages = new(PageCursor.Newest);
    private CancellationTokenSource? cancellation;
    private DatabaseSource? source;
    private FileSystemWatcher? journalWatcher;
    private readonly System.Windows.Forms.Timer journalDebounce = new() { Interval = JournalDebounceMilliseconds };
    private Snapshot? connectionPage;
    private string journalIdentity = "";
    private DateTime healthRefreshed;
    private CancellationTokenSource? healthCancellation;
    private bool healthLoading;
    private bool applying;
    private string diagnostics = "No database connected.";
    private List<ConnectionRow> rows = [];
    private int generation;
    private bool loading;
    private readonly HashSet<Task> operations = [];
    private bool closing, closeReady;

    public MainForm(DatabaseSource? initialSource, ViewerSettings settings, Func<MainForm, Task>? onReady = null)
    {
        this.settings = settings;
        live.Checked = this.settings.Live;
        timer.Interval = this.settings.PollMilliseconds;
        Text = "Cipherazzi — Network cryptography";
        Icon = applicationIcon;
        Font = new Font(UiTheme.BaseFontFamily, UiTheme.BaseFontSize);
        AutoScaleDimensions = new SizeF(UiTheme.DefaultDpi, UiTheme.DefaultDpi);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1440, 900);
        MinimumSize = new Size(1000, 650);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(246, 248, 251);
        KeyPreview = true;

        // Keep the command area measured by its contents and the results free to resize.
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 5,
            Padding = new Padding(8, 6, 8, 4)
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var commands = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill,
            Margin = Padding.Empty,
            AccessibleName = "Main commands"
        };
        var open = new CommandButton { Text = "&Connect…", AutoSize = true };
        var configure = new CommandButton { Text = "&Options…", AutoSize = true };
        var help = new CommandButton { Text = "Help", AutoSize = true };
        live.Anchor = AnchorStyles.Left;
        live.Margin = new Padding(6, 3, 6, 3);
        commands.Controls.AddRange([open, refresh, live, collect, report, configure, health, help]);
        databaseLabel.Text = "No database connected";
        databaseLabel.AutoSize = true;
        databaseLabel.Dock = DockStyle.None;
        databaseLabel.TextAlign = ContentAlignment.MiddleLeft;
        databaseLabel.Margin = new Padding(6, 0, 6, 3);
        commands.SetFlowBreak(help, true);
        commands.Controls.Add(databaseLabel);
        // Keep long journal paths from taking space away from the workspace; the tooltip carries the full path.
        void FitDatabaseLabel()
        {
            databaseLabel.MaximumSize = new Size(Math.Max(1,
                commands.ClientSize.Width - databaseLabel.Margin.Horizontal), databaseLabel.Font.Height + 4);
        }
        commands.SizeChanged += (_, _) => FitDatabaseLabel();
        databaseLabel.FontChanged += (_, _) => FitDatabaseLabel();
        root.Controls.Add(commands, 0, 0);

        // Keep rejected configuration visible until acknowledged, independently of capture health updates.
        var configurationNotice = new TableLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            Margin = new Padding(0, 2, 0, 4),
            Padding = new Padding(6, 4, 6, 4),
            Visible = this.settings.Warning is not null
        };
        configurationNotice.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        configurationNotice.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var configurationWarning = new Label
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            UseMnemonic = false,
            Text = this.settings.Warning ?? "",
            AccessibleName = "Configuration warning",
            AccessibleRole = AccessibleRole.Alert
        };
        var dismiss = new CommandButton
        {
            Text = "Dismiss",
            AutoSize = true,
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            AccessibleName = "Dismiss configuration warning"
        };
        dismiss.Click += (_, _) => configurationNotice.Visible = false;
        configurationNotice.Controls.Add(configurationWarning, 0, 0);
        configurationNotice.Controls.Add(dismiss, 1, 0);
        root.Controls.Add(configurationNotice, 0, 1);

        filters = new TableLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            ColumnCount = 6,
            Margin = new Padding(0, 2, 0, 4)
        };
        filters.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        filters.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        filters.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        filters.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        filters.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        filters.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        filters.Controls.Add(new Label { Text = "&Search", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        search.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        search.PlaceholderText = "SNI, address, process, cipher, or group";
        search.AccessibleName = "Search SNI, IP address, or process name";
        search.MaxLength = Query.MaximumSearchLength;
        filters.Controls.Add(search, 1, 0);
        var protocolLabel = new Label
        {
            Text = "&Protocol",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(8, 3, 4, 3)
        };
        filters.Controls.Add(protocolLabel, 2, 0);
        protocol.DropDownStyle = ComboBoxStyle.DropDownList;
        protocol.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        protocol.MinimumSize = new Size(160, 0);
        protocol.AccessibleName = "Observed protocol";
        protocol.Items.AddRange(FilterDialog.ProtocolNames);
        protocol.SelectedIndex = 0;
        filters.Controls.Add(protocol, 3, 0);
        incomplete.Anchor = AnchorStyles.Left;
        incomplete.Margin = new Padding(8, 3, 3, 3);
        filters.Controls.Add(incomplete, 4, 0);
        filters.Controls.Add(filterDialog, 5, 0);
        root.Controls.Add(filters, 0, 2);

        // Bound the displayed rows and avoid measuring every cell during live refresh.
        ResultGrid.Configure(grid, sizeToFont: false);
        grid.Name = "ConnectionsGrid";
        grid.AccessibleName = "Observed connections";
        grid.AllowUserToOrderColumns = true;
        grid.AutoGenerateColumns = false;
        grid.VirtualMode = true;
        grid.CellValueNeeded += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= rows.Count)
                return;
            var row = rows[e.RowIndex];
            e.Value = row.Value(grid.Columns[e.ColumnIndex].Name);
        };
        grid.BackgroundColor = Color.White;
        grid.GridColor = Color.FromArgb(230, 234, 240);
        grid.EnableHeadersVisualStyles = false;
        grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(231, 237, 245);
        grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(30, 49, 73);
        grid.ColumnHeadersHeight = 24;
        grid.RowTemplate.Height = 22;
        grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(217, 234, 252);
        grid.DefaultCellStyle.SelectionForeColor = Color.FromArgb(15, 38, 65);
        grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(248, 250, 253);
        foreach (var column in ColumnDefinitions.All)
        {
            grid.Columns.Add(new DataGridViewTextBoxColumn
            {
                CellTemplate = new ResultGrid.TextCell(),
                Name = column.Name,
                DataPropertyName = column.Name,
                HeaderText = column.Caption,
                Width = column.Width,
                MinimumWidth = ViewerSettings.MinimumColumnWidth,
                SortMode = DataGridViewColumnSortMode.NotSortable,
                ToolTipText = column.Description
            });
        }
        ApplyColumns();
        var split = UiLayout.Split(Orientation.Horizontal, new(1300, 600), 370, firstMinimum: 140);
        split.Panel1.Controls.Add(grid);
        details.AccessibleName = "Selected observation details";
        details.Clear("No observation selected.");
        split.Panel2.Controls.Add(details);
        // Create investigation controls on first selection, when their source and theme are known.
        foreach (var (caption, hint, create) in new (string, string, Func<InvestigationView>?)[]
        {
            ("Connections", "Browse captured connections and inspect their cryptographic evidence.", null),
            ("Visualizations", "Explore charts of observed protocols and algorithms.",
                () => new AnalyticsView(settings, visual: true)),
            ("Analytics", "Compare counts of observed protocols, algorithms, and applications.",
                () => new AnalyticsView(settings, visual: false)),
            ("Endpoint telemetry", "Inspect cryptographic reports from applications and providers.",
                () => new EndpointView(settings)),
            ("PQC readiness", "Assess post-quantum cryptography use and compare migration baselines.",
                () => new ReadinessView(settings)),
            ("Certificates", "Inspect observed public certificates and their cryptographic properties.",
                () => new CertificatesView(settings)),
            ("Policies", "Evaluate captured observations against the enabled cryptographic policies.",
                () => new PoliciesView(settings)),
            ("HTTP Spy", "Read decrypted HTTP and HTTPS requests and responses recorded by the collector.",
                () => new HttpSpyView(settings))
        })
        {
            var tab = new TabPage(caption) { ToolTipText = hint, AccessibleDescription = hint, Tag = create };
            if (create is null)
                tab.Controls.Add(split);
            tabs.TabPages.Add(tab);
        }
        root.Controls.Add(tabs, 0, 3);
        navigation = new TableLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            ColumnCount = 3,
            Margin = Padding.Empty
        };
        navigation.ColumnStyles.Add(new(SizeType.AutoSize));
        navigation.ColumnStyles.Add(new(SizeType.AutoSize));
        navigation.ColumnStyles.Add(new(SizeType.Percent, 100));
        navigation.Controls.Add(previous, 0, 0);
        navigation.Controls.Add(next, 1, 0);
        pageLabel.Anchor = AnchorStyles.Left;
        pageLabel.Margin = new Padding(6, 0, 0, 0);
        navigation.Controls.Add(pageLabel, 2, 0);
        root.Controls.Add(navigation, 0, 4);
        navigation.Visible = false;
        status.Text = "Connect to a capture journal or server database.";
        details.Clear("Connect to a database to view observations.");
        refresh.Enabled = live.Enabled = health.Enabled = filters.Enabled = false;
        Controls.Add(root);
        Controls.Add(status);

        open.Click += (_, _) => OpenDatabase();
        filterDialog.Click += (_, _) => OpenFilters();
        report.Click += async (_, _) => await TrackAsync(ExportReportAsync());
        collect.Click += async (_, _) => await TrackAsync(StartCollectorAsync());
        collectorTimer.Tick += (_, _) => UpdateCollectorAction();
        UpdateCollectorAction();
        grid.SetEmptyState("Open a capture journal", "View an existing local journal or replicated server database. " +
            "Start the collector separately.", "Connect…", OpenDatabase);

        // Explain viewer commands and expose the same guidance to assistive tools.
        hints.SetHints(
            (open, "Open an existing capture journal or replicated server database (Ctrl+O). " +
                "Start the collector separately."),
            (refresh, "Reload the current view from the connected database (F5), including when Live is off."),
            (live, "Automatically update the current view as new observations arrive. " +
                "Clear to pause viewer updates; collection continues. Older connection pages stay paused."),
            (configure, "Choose the viewer theme, refresh interval, page size, and displayed connection columns."),
            (collect, "Start the collector in its own window with the options you choose. Shown only while no " +
                "collector is running."),
            (health, "Show collector status, capture losses, inspection limits, and retention."),
            (help, "Open Cipherazzi help on GitHub in your default browser (F1)."),
            (search, "Search observations in the current view (Ctrl+F). Press Escape to clear the search."),
            (protocol, "Filter observations by the observed protocol."),
            (incomplete, "Show only partial exchanges where the full negotiation was not observed."),
            (previous, "Show newer connections. Live updates resume on the newest page if enabled."),
            (next, "Show the next page of older connections. Live updates pause while browsing older pages."));
        configure.Click += async (_, _) =>
        {
            this.settings.Live = live.Checked;
            using var dialog = new SettingsDialog(this.settings, grid);
            if (dialog.ShowDialog(this) != DialogResult.OK)
                return;
            timer.Interval = this.settings.PollMilliseconds;
            ApplyColumns();
            ApplyTheme();
            ResetPages();
            foreach (var view in views)
                if (view is ReadinessView or CertificatesView or PoliciesView)
                    view.Reset();
            await RefreshWorkspaceAsync(clear: true);
        };
        var columnMenu = new ContextMenuStrip();
        columnMenu.Items.Add("Display &options…", null, (_, _) => configure.PerformClick());
        grid.ColumnHeaderMouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Right)
                columnMenu.Show(Cursor.Position);
        };
        refresh.Click += async (_, _) => await RefreshWorkspaceAsync();
        health.Click += (_, _) => ShowText("Capture health", diagnostics);
        details.CertificateRequested += async hash => await TrackAsync(OpenCertificateAsync(hash));
        help.Click += (_, _) =>
        {
            // Open product help in the configured browser.
            try
            {
                Process.Start(new ProcessStartInfo("https://github.com/NoMoreFood/Cipherazzi")
                {
                    UseShellExecute = true
                });
            }
            catch (Exception error)
            {
                status.ForeColor = UiTheme.Error;
                status.Text = "Help could not be opened. " + error.Message;
            }
        };
        tabs.SelectedIndexChanged += async (_, _) =>
        {
            if (tabs.SelectedIndex != 0)
            {
                ++generation;
                cancellation?.Cancel();
                loading = false;
                refresh.Enabled = true;
            }
            OpenSelectedView();
            PauseViews(ActiveView);
            navigation.Visible = source is not null && tabs.SelectedIndex == 0;
            protocol.Visible = protocolLabel.Visible = incomplete.Visible =
                ActiveView is not (EndpointView or CertificatesView or HttpSpyView);
            filterDialog.Visible = ActiveView is not (CertificatesView or HttpSpyView);
            UpdateReportAction();
            search.PlaceholderText = ActiveView switch
            {
                EndpointView => "Provider, event, peer, or cipher",
                HttpSpyView => "Host, header, body, process; header:x-api, body:error, status:4xx",
                CertificatesView => "Subject, issuer, SAN, fingerprint, computer, or application",
                _ => "SNI, address, process, cipher, or group"
            };
            await RefreshWorkspaceAsync(clear: true);
        };
        search.TextChanged += (_, _) => DebounceFilter();
        protocol.SelectedIndexChanged += (_, _) => DebounceFilter();
        incomplete.CheckedChanged += (_, _) => DebounceFilter();
        grid.CurrentCellChanged += (_, _) => ShowSelection();
        previous.Click += async (_, _) =>
        {
            pages.Newer();
            await RefreshAsync(clear: true);
        };
        next.Click += async (_, _) =>
        {
            if (rows.Count == 0)
                return;
            var last = rows[^1];
            pages.Older(new PageCursor(last.FirstUs, last.Id));
            await RefreshAsync(clear: true);
        };
        debounce.Tick += async (_, _) =>
        {
            debounce.Stop();
            ResetPages();
            await RefreshWorkspaceAsync(clear: true);
        };
        timer.Tick += async (_, _) =>
        {
            if (live.Checked && !loading && !debounce.Enabled)
            {
                if (tabs.SelectedIndex == 0 && pages.Page == 0)
                    await RefreshAsync(streaming: true);
                else if (tabs.SelectedIndex != 0)
                    await RefreshActiveViewAsync(false);
            }
        };
        journalDebounce.Tick += async (_, _) =>
        {
            journalDebounce.Stop();
            if (live.Checked && pages.Page == 0 && !loading && !debounce.Enabled)
                await RefreshWorkspaceAsync(streaming: true);
        };
        live.CheckedChanged += async (_, _) =>
        {
            if (!live.Checked)
            {
                ++generation;
                cancellation?.Cancel();
                loading = false;
                refresh.Enabled = true;
                PauseViews();
            }
            if (live.Checked && pages.Page == 0)
                await RefreshWorkspaceAsync();
            UpdatePageLabel();
        };
        KeyDown += async (_, e) =>
        {
            if (e.Control && e.KeyCode == Keys.O)
            {
                e.SuppressKeyPress = true;
                OpenDatabase();
            }
            else if (e.KeyCode == Keys.F1)
            {
                e.SuppressKeyPress = true;
                help.PerformClick();
            }
            else if (e.KeyCode == Keys.F5)
            {
                e.SuppressKeyPress = true;
                await RefreshWorkspaceAsync();
            }
        };
        FormClosing += async (_, e) =>
        {
            if (closeReady)
                return;
            e.Cancel = true;
            if (closing)
                return;
            closing = true;
            ++generation;
            timer.Stop();
            collectorTimer.Stop();
            debounce.Stop();
            journalDebounce.Stop();
            journalWatcher?.Dispose();
            cancellation?.Cancel();
            detailCancellation?.Cancel();
            exportCancellation?.Cancel();
            healthCancellation?.Cancel();
            PauseViews();
            Enabled = false;
            status.Text = "Closing…";

            // Keep the UI context alive until cancelled queries have finished their continuations.
            while (operations.Count != 0)
            {
                try { await Task.WhenAll(operations.ToArray()); }
                catch (Exception) { }
                await Task.Yield();
            }
            await Task.WhenAll(views.Select(view => view.DrainAsync()));
            closeReady = true;
            Close();
        };
        SystemEvents.UserPreferenceChanged += OnSystemThemeChanged;
        FontChanged += (_, _) => UpdateTextMetrics();
        DpiChanged += (_, _) => UpdateTextMetrics();
        UpdateTextMetrics();
        UiTheme.Apply(this, this.settings.Theme);
        Shown += async (_, _) =>
        {
            var desktop = Screen.FromControl(this).WorkingArea;
            Size = new Size(Math.Min(Width, desktop.Width), Math.Min(Height, desktop.Height));
            if (initialSource is not null)
            {
                SetSource(initialSource);
                await RefreshAsync(clear: true);
            }
            if (onReady is not null)
                await onReady(this);
            else
            {
                timer.Start();
                collectorTimer.Start();
            }
        };
    }

    protected override bool ProcessCmdKey(ref Message message, Keys keyData)
    {
        if (keyData == (Keys.Control | Keys.F) && search.Enabled && search.Visible)
        {
            search.Focus();
            search.SelectAll();
            return true;
        }
        if (keyData == Keys.Escape && search.ContainsFocus && search.TextLength > 0)
        {
            search.Clear();
            return true;
        }
        return base.ProcessCmdKey(ref message, keyData);
    }

    private void ResetPages()
    {
        pages.Reset();
    }

    private void OnSystemThemeChanged(object sender, UserPreferenceChangedEventArgs e)
    {
        if (settings.Theme == "System" && IsHandleCreated && !IsDisposed)
            BeginInvoke(ApplyTheme);
    }

    private void ApplyTheme()
    {
        var previousDark = UiTheme.Dark;
        UiTheme.Select(settings.Theme);
        if (previousDark != UiTheme.Dark && IsHandleCreated)
            RecreateHandle();
        UiTheme.Apply(this);
    }

    private void ApplyColumns()
    {
        grid.CurrentCell = null;
        foreach (var (column, index) in settings.Columns.Select((column, index) => (column, index)))
        {
            var item = grid.Columns[column.Name]!;
            item.Visible = column.Visible;
            item.Width = Math.Max(item.MinimumWidth, column.Width * DeviceDpi / UiTheme.DefaultDpi);
            item.DisplayIndex = index;
        }
    }

    private Query CurrentQuery() => (ActiveView is EndpointView ? endpointScope : connectionScope) with
    {
        Search = search.Text.Trim(),
        Protocol = ActiveView is EndpointView ? endpointScope.Protocol :
            protocol.SelectedIndex == 0 ? "" : protocol.Text,
        Incomplete = ActiveView is not EndpointView && incomplete.Checked,
        Before = pages.Cursor,
        PageSize = settings.PageSize,
        IncludeHttp = settings.ShowHttp,
        IncludeLoopback = settings.ShowLoopback
    };

    private void OpenFilters()
    {
        var target = ActiveView is EndpointView ? InvestigationTarget.Endpoints : InvestigationTarget.Connections;
        try
        {
            using var dialog = new FilterDialog(settings, CurrentQuery(), target, Font);
            if (dialog.ShowDialog(this) == DialogResult.OK && dialog.SelectedQuery is { } query)
                ApplyFilters(query, target);
        }
        catch (Exception error) when (error is ArgumentException or InvalidDataException)
        { status.Text = "Filters could not be opened. " + error.Message; }
    }

    internal void ApplyFilters(Query query, InvestigationTarget target)
    {
        query.Validate(target);
        if (target == InvestigationTarget.Endpoints)
            endpointScope = query.CopyScope();
        else
        {
            connectionScope = query.CopyScope();
            if (query.Protocol.Length > 0 && !protocol.Items.Contains(query.Protocol))
                protocol.Items.Add(query.Protocol);
            protocol.SelectedItem = query.Protocol.Length == 0 ? FilterDialog.ProtocolNames[0] : query.Protocol;
            incomplete.Checked = query.Incomplete;
        }
        search.Text = query.Search;
        DebounceFilter();
        UpdateFilterHint();
    }

    private void UpdateFilterHint()
    {
        var query = CurrentQuery();
        var text = $"{query.Conditions.Count} field conditions" +
            (query.HasDateRange ? " · Explicit dates (UTC)" : "") +
            ". Set dates and field conditions, or load a saved search.";
        hints.SetToolTip(filterDialog, text);
        filterDialog.AccessibleDescription = text;
        filterDialog.Text = query.HasAdvancedFilters ? "&Filters… *" : "&Filters…";
    }

    // Offer to start a collector only while none is running.
    private void UpdateCollectorAction() => collect.Visible = !CollectorLauncher.Running();

    private async Task StartCollectorAsync()
    {
        if (CollectorLauncher.Locate() is not { } collector)
        {
            status.ForeColor = UiTheme.Error;
            status.Text = "Cipherazzi.Collector.exe was not found beside the viewer.";
            return;
        }
        using var dialog = new CollectorDialog(source is { Provider: DatabaseProvider.Sqlite } ? source.FilePath : null,
            collector) { Font = Font };
        UiTheme.Apply(dialog, settings.Theme);
        if (dialog.ShowDialog(this) != DialogResult.OK || dialog.Options is not { } options)
            return;
        status.ForeColor = UiTheme.Foreground;
        status.Text = "Starting collector…";
        Process started;
        try { started = CollectorLauncher.Start(options, collector); }
        catch (System.ComponentModel.Win32Exception error) when (CollectorLauncher.WasCancelled(error))
        {
            status.Text = "The collector was not started because administrator approval was declined.";
            return;
        }
        catch (Exception error)
        {
            status.ForeColor = UiTheme.Error;
            status.Text = "The collector could not be started. " + error.Message;
            return;
        }
        using (started)
        {
            collect.Visible = false;

            // Follow the new journal as soon as the collector creates it.
            var journal = Path.GetFullPath(options.Journal);
            var deadline = DateTime.UtcNow.AddSeconds(JournalCreationTimeoutSeconds);
            while (!closing && !started.HasExited && !File.Exists(journal) && DateTime.UtcNow < deadline)
                await Task.Delay(JournalCreationPollMilliseconds);
            if (closing)
                return;
            if (started.HasExited && started.ExitCode != 0)
            {
                status.ForeColor = UiTheme.Error;
                status.Text = $"The collector stopped with exit code {started.ExitCode}.";
                UpdateCollectorAction();
                return;
            }
            if (!File.Exists(journal))
            {
                status.Text = "The collector has not created its journal yet.";
                return;
            }
            await Task.Delay(JournalSettleDelayMilliseconds);
            try { await CollectorLauncher.StartTargetAsync(options, started); }
            catch (Exception error)
            {
                status.ForeColor = UiTheme.Error;
                status.Text = "The collector started, but the target could not be launched. " + error.Message;
                return;
            }
            if (source is not { Provider: DatabaseProvider.Sqlite } ||
                !source.FilePath.Equals(journal, StringComparison.OrdinalIgnoreCase))
                SetSource(DatabaseSource.Sqlite(journal));
            status.Text = options.Live ? "Collector started." : "Replaying the capture.";
            await RefreshWorkspaceAsync(clear: true);

            // Keep failures visible after the collector's console closes; closing the viewer leaves capture running.
            while (!closing && !started.HasExited)
                await Task.Delay(CollectorExitPollMilliseconds);
            if (!closing && started.ExitCode != 0)
            {
                status.ForeColor = UiTheme.Error;
                status.Text = $"The collector stopped with exit code {started.ExitCode}.";
                UpdateCollectorAction();
            }
        }
    }

    private void UpdateReportAction()
    {
        report.Visible = exportCancellation is not null || source is not null &&
            (tabs.SelectedIndex == 0 || ActiveView is EndpointView or PoliciesView or HttpSpyView);
        report.Enabled = source is not null;
        var har = exportCancellation is null ? ActiveView is HttpSpyView : exportingHar;
        report.Text = exportCancellation is null ? har ? "&Export HAR…" : "&Bulk export…" :
            har ? "Cancel HAR &export" : "Cancel &bulk export";
        report.AccessibleName = har ? "Export matching HTTP Spy messages as HAR" : "Export matching evidence";
        UpdateFilterHint();
    }

    private async Task ExportReportAsync()
    {
        if (exportCancellation is not null)
        {
            exportCancellation.Cancel();
            return;
        }
        if (ActiveView is HttpSpyView)
        {
            using var har = new SaveFileDialog
            {
                Filter = "HAR files (*.har)|*.har",
                DefaultExt = "har",
                FileName = "Cipherazzi-httpspy.har",
                Title = "Export matching HTTP Spy messages as HAR"
            };
            if (har.ShowDialog(this) == DialogResult.OK)
                await ExportHarAsync(har.FileName);
            return;
        }
        var kind = ActiveView switch
        {
            EndpointView => ReportKind.Endpoints,
            PoliciesView => ReportKind.Policies,
            _ => ReportKind.Connections
        };
        using var dialog = new SaveFileDialog
        {
            Filter = "CSV files (*.csv)|*.csv|JSON Lines (*.jsonl)|*.jsonl",
            DefaultExt = "csv",
            FileName = "Cipherazzi-" + kind.ToString().ToLowerInvariant() + ".csv",
            Title = "Export all matching " + kind.ToString().ToLowerInvariant()
        };
        if (dialog.ShowDialog(this) == DialogResult.OK)
            await ExportMatchingAsync(dialog.FileName, kind);
    }

    internal async Task<long?> ExportMatchingAsync(string path, ReportKind kind)
    {
        if (source is not { } selected || exportCancellation is not null)
            return null;
        var query = CurrentQuery().CopyScope();
        if (kind == ReportKind.Policies && ActiveView is PoliciesView policies)
            query = policies.ExportQuery(query);
        var rules = settings.ScopedPolicies.Select(policy => policy.Clone()).ToArray();
        return await RunExportAsync(path, "matching evidence", "rows", false, (progress, token) =>
            Task.Run(() => ReportExport.Write(selected, query, kind, path, rules, token, progress), token));
    }

    // Exports the decoded HTTP Spy messages matching the current search.
    internal async Task<long?> ExportHarAsync(string path)
    {
        if (source is not { } selected || exportCancellation is not null)
            return null;
        var text = search.Text.Trim();
        return await RunExportAsync(path, "HTTP Spy messages", "messages", true, async (progress, token) =>
        {
            var count = 0L;
            await ExportFile.WriteAsync(path, (stream, cancellation) => Task.Run(() =>
                count = HttpSpyStore.WriteHar(selected, text, stream, cancellation, progress), cancellation), token,
                selected);
            return count;
        });
    }

    private async Task<long?> RunExportAsync(string path, string noun, string unit, bool har,
        Func<IProgress<long>, CancellationToken, Task<long>> write)
    {
        using var cancellation = new CancellationTokenSource();
        exportCancellation = cancellation;
        exportingHar = har;
        UpdateReportAction();
        status.ForeColor = UiTheme.Foreground;
        status.Text = $"Exporting {noun}…";
        try
        {
            var progress = new Progress<long>(count =>
            {
                if (!closing && ReferenceEquals(exportCancellation, cancellation))
                    status.Text = $"Exporting {noun}… {count:N0} {unit}";
            });
            var count = await write(progress, cancellation.Token);
            if (!closing)
                status.Text = $"Exported {count:N0} {unit} to {Path.GetFileName(path)}.";
            return count;
        }
        catch (OperationCanceledException)
        {
            if (!closing)
                status.Text = "Export cancelled.";
            return null;
        }
        catch (Exception error)
        {
            if (!closing)
            {
                status.ForeColor = UiTheme.Error;
                status.Text = "Export could not be saved. " + error.Message;
            }
            return null;
        }
        finally
        {
            exportCancellation = null;
            if (!closing)
                UpdateReportAction();
        }
    }

    private void ClearFilters()
    {
        // Clear the active investigation's shared filters through the ordinary refresh path.
        search.Clear();
        if (ActiveView is EndpointView)
            endpointScope = new("", "", false, PageCursor.Newest);
        else
            connectionScope = new("", "", false, PageCursor.Newest);
        protocol.SelectedIndex = 0;
        incomplete.Checked = false;
        DebounceFilter();
    }

    private async Task TrackAsync(Task operation)
    {
        operations.Add(operation);
        try { await operation; }
        finally { operations.Remove(operation); }
    }

    private InvestigationView? ActiveView => tabs.SelectedTab is { Controls.Count: > 0 } tab ?
        tab.Controls[0] as InvestigationView : null;

    private void OpenSelectedView()
    {
        if (tabs.SelectedTab is not { Tag: Func<InvestigationView> create } tab)
            return;
        var view = create();
        view.RefreshRequested += async () => await RefreshActiveViewAsync(true);
        view.ConnectRequested += OpenDatabase;
        view.ClearFiltersRequested += ClearFilters;
        view.FilterRequested += value => { tabs.SelectedIndex = 0; search.Text = value; };
        if (view is HttpSpyView httpSpy)
            httpSpy.ConnectionRequested += row =>
            {
                tabs.SelectedIndex = 0;
                var query = new Query("", "", false, PageCursor.Newest)
                {
                    FromUs = Math.Max(0, row.FlowStartedUs - HttpSpyCorrelationBeforeUs),
                    ToUs = row.StartedUs + HttpSpyCorrelationAfterUs,
                    Conditions =
                    [
                        new(ObservationField.ClientAddress, FilterComparison.Equals, row.ClientAddress),
                        new(ObservationField.ServerAddress, FilterComparison.Equals, row.ServerAddress),
                        new(ObservationField.ServerPort, FilterComparison.Equals,
                            row.ServerPort.ToString(System.Globalization.CultureInfo.InvariantCulture)),
                        new(ObservationField.ClientPort, FilterComparison.Equals,
                            row.ConnectionClientPort.ToString(System.Globalization.CultureInfo.InvariantCulture))
                    ]
                };
                ApplyFilters(query, InvestigationTarget.Connections);
            };
        if (view is PoliciesView policies)
            policies.PoliciesChanged += async () =>
            {
                views.OfType<ReadinessView>().FirstOrDefault()?.Reset();
                await RefreshWorkspaceAsync(clear: true);
            };
        views.Add(view);
        tab.Tag = null;

        // Apply the tab's DPI and theme before laying out its child controls.
        view.SuspendLayout();
        tab.Controls.Add(view);
        UiTheme.Apply(view);
        view.ResumeLayout(true);
    }

    private void PauseViews(InvestigationView? except = null)
    {
        foreach (var view in views)
            if (view != except)
                view.Pause();
    }

    private Task RefreshActiveViewAsync(bool force) => closing ? Task.CompletedTask :
        TrackAsync(Task.WhenAll(RefreshHealthAsync(force),
            ActiveView?.RefreshAsync(source, CurrentQuery(), force) ?? Task.CompletedTask));

    private async Task RefreshHealthAsync(bool force)
    {
        if (source is null || !force &&
            (healthLoading || DateTime.UtcNow - healthRefreshed < UiTheme.HealthRefreshInterval))
            return;
        healthCancellation?.Cancel();
        healthCancellation?.Dispose();
        healthCancellation = new();
        var token = healthCancellation.Token;
        var selectedSource = source;
        healthLoading = true;
        try
        {
            var health = await Task.Run(() => Database.ReadHealth(selectedSource, token), token);
            if (!closing && !token.IsCancellationRequested && source == selectedSource)
                ApplyHealth(health);
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (!closing && !token.IsCancellationRequested && source == selectedSource)
            {
                healthRefreshed = DateTime.UtcNow;
                diagnostics = "Capture health unavailable. " + error.Message;
            }
        }
        finally
        {
            if (!token.IsCancellationRequested)
                healthLoading = false;
        }
    }

    private void ApplyHealth(CaptureHealth health)
    {
        healthRefreshed = DateTime.UtcNow;
        status.ForeColor = UiTheme.Foreground;
        status.Text = health.Health.Replace("Latest session:", "Capture session:", StringComparison.Ordinal) +
            $" · Checked {DateTime.Now:T}";
        hints.SetToolTip(status, status.Text);
        diagnostics = health.Diagnostics;
    }

    private Task RefreshWorkspaceAsync(bool clear = false, bool streaming = false) => tabs.SelectedIndex == 0 ?
        RefreshAsync(clear, streaming) : RefreshActiveViewAsync(!streaming);

    private void UpdateTextMetrics()
    {
        // Keep native text and row heights usable as Windows text size or monitor DPI changes.
        var spacing = Math.Max(1, DeviceDpi / UiTheme.DefaultDpiF);
        protocol.FitItems();
        grid.ColumnHeadersHeight = Font.Height + (int)(6 * spacing);
        grid.RowTemplate.Height = Font.Height + (int)(4 * spacing);
        foreach (DataGridViewColumn column in grid.Columns)
            column.MinimumWidth = Math.Max((int)(ViewerSettings.MinimumColumnWidth * spacing),
                TextRenderer.MeasureText(column.HeaderText, Font).Width + (int)(12 * spacing));
        grid.Columns["Time"]!.MinimumWidth = TextRenderer.MeasureText("00:00:00.000", Font).Width + (int)(8 * spacing);
        foreach (DataGridViewRow row in grid.Rows)
            row.Height = grid.RowTemplate.Height;
        status.Height = Font.Height + (int)(6 * spacing);
    }

    private void DebounceFilter()
    {
        // A changed filter invalidates in-flight results immediately, before the debounced query starts.
        ++generation;
        cancellation?.Cancel();
        loading = false;
        ResetPages();
        rows = [];
        grid.RowCount = 0;
        grid.SetEmptyState("Filtering connections…", "Updating observations for the selected filters.");
        previous.Enabled = next.Enabled = false;
        details.Clear("Filtering observations…");
        detailKey = "";
        detailCancellation?.Cancel();
        foreach (var view in views)
            view.Reset();
        status.Text = "Filtering observations…";
        debounce.Stop();
        debounce.Start();
        UpdateFilterHint();
    }

    private void SetSource(DatabaseSource selected)
    {
        exportCancellation?.Cancel();
        source = selected;
        healthCancellation?.Cancel();
        healthLoading = false;
        healthRefreshed = default;
        refresh.Visible = live.Visible = health.Visible = true;
        navigation.Visible = tabs.SelectedIndex == 0;
        refresh.Enabled = live.Enabled = health.Enabled = filters.Enabled = true;
        UpdateReportAction();
        foreach (var view in views)
            view.SetSource(selected);
        detailKey = "";
        detailCancellation?.Cancel();
        databaseLabel.Text = selected.DisplayName;
        hints.SetToolTip(databaseLabel, selected.DisplayName);
        connectionPage = null;
        journalIdentity = "";
        journalWatcher?.Dispose();
        journalWatcher = null;
        if (selected.Provider == DatabaseProvider.Sqlite)
        {
            // File notifications reduce latency; unavailable directories still use revision checks and manual refresh.
            try
            {
                journalWatcher = new FileSystemWatcher(Path.GetDirectoryName(selected.FilePath)!,
                    Path.GetFileName(selected.FilePath) + "*")
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName,
                    SynchronizingObject = this
                };
                FileSystemEventHandler changed = (_, _) =>
                {
                    if (!IsDisposed && !closing && !journalDebounce.Enabled)
                        journalDebounce.Start();
                };
                journalWatcher.Changed += changed;
                journalWatcher.Created += changed;
                journalWatcher.EnableRaisingEvents = true;
            }
            catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException)
            {
                journalWatcher?.Dispose();
                journalWatcher = null;
            }
        }
        ResetPages();
    }

    private async void OpenDatabase()
    {
        using var dialog = new ConnectionDialog(source) { Font = Font };
        UiTheme.Apply(dialog, settings.Theme);
        if (dialog.ShowDialog(this) != DialogResult.OK || dialog.Source is null)
            return;
        SetSource(dialog.Source);
        diagnostics = "Loading capture health…";
        await RefreshWorkspaceAsync(clear: true);
    }

    private ConnectionRow? SelectedRow => grid.CurrentRow is { Index: >= 0 } current && current.Index < rows.Count ?
        rows[current.Index] : null;

    private void UpdatePageLabel()
    {
        pageLabel.Text = $"Page {pages.Page + 1}  •  {rows.Count:N0} observations  •  " +
            (pages.Page > 0 ? "Viewer updates: historical page" : live.Checked ? "Viewer updates: live" :
                "Viewer updates: paused");
    }

    private Task RefreshAsync(bool clear = false, bool streaming = false) =>
        TrackAsync(LoadConnectionsAsync(clear, streaming));

    private async Task LoadConnectionsAsync(bool clear, bool streaming)
    {
        if (source is null || IsDisposed || closing || tabs.SelectedIndex != 0)
            return;
        cancellation?.Cancel();
        cancellation?.Dispose();
        cancellation = new CancellationTokenSource();
        var token = cancellation.Token;
        var current = ++generation;
        loading = true;
        if (!streaming)
        {
            refresh.Enabled = previous.Enabled = next.Enabled = false;
            status.Text = "Loading observations…";
        }
        if (clear)
        {
            connectionPage = null;
            rows = [];
            grid.RowCount = 0;
            grid.SetEmptyState("Loading connections…", "Reading observations from the connected database.");
            details.Clear("Loading observations…");
            pageLabel.Text = "Loading…";
        }
        var query = CurrentQuery();
        var selectedSource = source;
        var previousPage = streaming ? connectionPage : null;
        var checkHealth = DateTime.UtcNow - healthRefreshed >= UiTheme.HealthRefreshInterval;
        var policy = settings.Policy;
        try
        {
            var (snapshot, health) = await Task.Run(() =>
            {
                var result = Database.ReadIfChanged(selectedSource, query, token, previousPage?.Stamp, policy,
                    previousPage);
                var health = result is not null ? new CaptureHealth(result.Health, result.Diagnostics) :
                    checkHealth ? Database.ReadHealth(selectedSource, token) : null;
                return (result, health);
            }, token);
            if (current != generation || IsDisposed || streaming && !live.Checked)
                return;
            if (health is not null)
                ApplyHealth(health);
            if (snapshot is null)
                return;

            // A replacement journal has its own row identities and pagination cursors.
            if (journalIdentity.Length > 0 && journalIdentity != snapshot.Stamp.Identity)
            {
                var historical = pages.Page > 0;
                ResetPages();
                rows = [];
                grid.RowCount = 0;
                detailKey = "";
                detailCancellation?.Cancel();
                details.Clear("No observation selected.");
                if (historical)
                {
                    await RefreshAsync(clear: true);
                    return;
                }
            }

            if (previousPage is null || !ReferenceEquals(previousPage.Rows, rows) || !UpdateLiveRows(snapshot.Rows))
            {
                // Apply a bounded window in place so selection and the reader's scroll position survive new arrivals.
                var hadSelection = SelectedRow is not null;
                var position = grid.FindPosition(rows, snapshot.Rows, row => row.Id);
                var horizontalOffset = grid.HorizontalScrollingOffset;
                applying = true;
                rows = snapshot.Rows;
                grid.RowCount = rows.Count;
                grid.SetEmptyState("No matching connections",
                    "Clear filters or include partial exchanges to broaden the view.",
                    "Clear filters", ClearFilters);
                if (position.Selected >= 0)
                    grid.CurrentCell = grid.Rows[position.Selected].Cells[grid.CurrentCell?.ColumnIndex ??
                        grid.Columns.GetFirstColumn(DataGridViewElementStates.Visible)!.Index];
                else if (hadSelection)
                    grid.CurrentCell = null;
                if (rows.Count != 0)
                    grid.FirstDisplayedScrollingRowIndex = Math.Max(0, position.FirstVisible);
                grid.HorizontalScrollingOffset = horizontalOffset;
                grid.Invalidate();
                applying = false;
                ShowSelection();
            }
            connectionPage = snapshot;
            journalIdentity = snapshot.Stamp.Identity;
            next.Enabled = snapshot.HasMore;
            previous.Enabled = pages.Page > 0;
            UpdatePageLabel();
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (current != generation || IsDisposed)
                return;
            connectionPage = null;
            status.ForeColor = UiTheme.Error;
            status.Text = streaming ? "Database query failed · retrying…" : "Database query failed. Refresh to retry.";
            diagnostics = error.Message;
            if (clear)
            {
                details.Clear(error.Message);
                pageLabel.Text = "No observations";
                grid.SetEmptyState("Connections unavailable", "Check the database connection and refresh to retry.",
                    "Refresh", () => refresh.PerformClick());
            }
        }
        finally
        {
            if (current == generation && !IsDisposed)
            {
                applying = false;
                loading = false;
                refresh.Enabled = true;
            }
        }
    }

    private bool UpdateLiveRows(List<ConnectionRow> updated)
    {
        // Rows that stayed in the same positions keep their selection, scrolling, and inspector.
        if (rows.Count != updated.Count)
            return false;
        for (var index = 0; index < rows.Count; ++index)
            if (rows[index].Id != updated[index].Id)
                return false;

        var previous = rows;
        rows = updated;
        var first = grid.FirstDisplayedScrollingRowIndex;
        if (first >= 0)
        {
            var end = Math.Min(rows.Count, first + grid.DisplayedRowCount(includePartialRow: true));
            for (var index = first; index < end; ++index)
                if (!ReferenceEquals(previous[index], rows[index]))
                    grid.InvalidateRow(index);
        }
        if (grid.CurrentRow is { Index: >= 0 } selected &&
            !ReferenceEquals(previous[selected.Index], rows[selected.Index]))
            ShowSelection();
        return true;
    }

    private async void ShowSelection() => await TrackAsync(LoadSelectionAsync());

    private async Task LoadSelectionAsync()
    {
        if (applying || closing)
            return;
        if (SelectedRow is not { } row)
        {
            detailKey = "";
            detailCancellation?.Cancel();
            details.Clear(rows.Count == 0 ? "No matching observations." : "No observation selected.");
            return;
        }
        var key = $"{source?.CacheKey}:{row.Id}:{string.Join('|', row.Certificates)}";
        if (key == detailKey)
        {
            RenderSelection(row, row.Certificates);
            return;
        }
        detailKey = key;
        certificateProperties = [];
        detailCancellation?.Cancel();
        detailCancellation?.Dispose();
        detailCancellation = new();
        var token = detailCancellation.Token;
        RenderSelection(row, []);
        if (row.Certificates.Length == 0 || source is null)
            return;
        var selectedSource = source;
        List<ObservationProperty> properties;
        try
        {
            properties = await Task.Run(() => Insights.ReadCertificates(selectedSource,
                row.Certificates, token), token);
        }
        catch (OperationCanceledException) { return; }
        catch (Exception error)
        {
            properties = [new("Certificates", "Read status", error.Message)];
        }
        if (IsDisposed || key != detailKey || token.IsCancellationRequested || SelectedRow is not { } current ||
            current.Id != row.Id)
            return;
        certificateProperties = properties;
        RenderSelection(current, current.Certificates);
    }

    private void RenderSelection(ConnectionRow row, string[] certificates)
    {
        // Summarize the current observation, which may refresh while certificate metadata loads.
        var protocol = row.Value("Protocol");
        var http = protocol == "HTTP";
        var title = row.Value("Peer") + " · " + (http ? "HTTP — unencrypted" : row.Tls);
        var findings = row.Value("Findings");
        var authentication = row.Value("EndpointSignature");
        if (authentication is "" or "Not observed")
            authentication = row.Value(protocol == "SSH" ? "Authentication" : "Signature");
        if (authentication is "" or "Encrypted")
            authentication = "Not observed";
        string Evidence(string name) => row.Value(name) is { Length: > 0 } value ? value : "Not observed";
        var cipher = row.Value("Cipher") is "" or "Not observed" or "—" ? Evidence("Encryption") : row.Value("Cipher");
        var overview = "Protocol / algorithm findings: " + (findings.Length == 0 ? "None" : findings) +
            (http ? $"\nHTTP protection: {Evidence("Encryption")}\n{Evidence("Confirmation")}" :
                $"\nCipher: {cipher} · Keys: {Evidence("Group")} ({Evidence("GroupClass")})" +
                $"\nHandshake auth: {authentication} · Endpoint: {Evidence("Confirmation")}");
        if (protocol == "Unknown")
            title += " · " + row.State;
        details.Show(row.Id.ToString(), title, [.. row.Properties, .. certificateProperties], certificates, overview);
    }

    private async Task OpenCertificateAsync(string hash)
    {
        if (details.CertificateBusy || SelectedRow is not { } row || source is not { } selectedSource)
            return;
        details.CertificateBusy = true;
        status.Text = "Loading public certificate data…";
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(
            detailCancellation?.Token ?? CancellationToken.None);
        cancellation.CancelAfter(UiTheme.CertificateLoadTimeout);
        try
        {
            // Read and validate the linked certificate without blocking selection or collection.
            var der = await Task.Run(() => CertificateInventory.ReadDer(selectedSource, hash, cancellation.Token),
                cancellation.Token);
            if (closing || IsDisposed || source != selectedSource || SelectedRow?.Id != row.Id ||
                cancellation.IsCancellationRequested)
                return;
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            X509Certificate2UI.DisplayCertificate(certificate, Handle);
            if (!closing && !IsDisposed && source == selectedSource)
                status.Text = "Public certificate opened.";
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (!closing && !IsDisposed && source == selectedSource && SelectedRow?.Id == row.Id)
                status.Text = "Certificate could not be opened. " + error.Message;
        }
        finally
        {
            if (!IsDisposed)
                details.CertificateBusy = false;
        }
    }

    private void ShowText(string title, string text)
    {
        using var dialog = new Form
        {
            Text = title,
            Font = Font,
            ClientSize = new Size(820, 510),
            MinimumSize = new Size(600, 360),
            StartPosition = FormStartPosition.CenterParent,
            Padding = new Padding(16),
            MinimizeBox = false,
            MaximizeBox = false
        };
        dialog.Controls.Add(new TextBox
        {
            Text = text.ReplaceLineEndings(),
            Multiline = true,
            ReadOnly = true,
            Dock = DockStyle.Fill,
            ScrollBars = ScrollBars.Vertical,
            BackColor = SystemColors.Window
        });
        UiTheme.Apply(dialog, settings.Theme);
        dialog.ShowDialog(this);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            timer.Dispose();
            collectorTimer.Dispose();
            debounce.Dispose();
            journalDebounce.Dispose();
            hints.Dispose();
            journalWatcher?.Dispose();
            cancellation?.Cancel();
            cancellation?.Dispose();
            cancellation = null;
            healthCancellation?.Cancel();
            healthCancellation?.Dispose();
            healthCancellation = null;
            detailCancellation?.Cancel();
            detailCancellation?.Dispose();
            detailCancellation = null;
            SystemEvents.UserPreferenceChanged -= OnSystemThemeChanged;
        }
        base.Dispose(disposing);
        if (disposing)
            applicationIcon.Dispose();
    }
}

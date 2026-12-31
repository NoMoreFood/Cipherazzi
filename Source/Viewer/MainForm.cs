using System.ComponentModel;
using System.Diagnostics;
using Microsoft.Win32;

namespace Cipherazzi.Viewer;

internal sealed partial class MainForm : Form
{
    private readonly ResultGrid grid = new();
    private readonly InputTextBox search = new();
    private readonly ChoiceBox protocol = new() { AutoSize = true };
    private readonly CheckBox incomplete = new() { Text = "Partial E&xchanges", AutoSize = true };
    private readonly CheckBox live = new() { Text = "&Live", Checked = true, AutoSize = true, Visible = false };
    private readonly CommandButton refresh = new() { Text = "&Refresh", AutoSize = true, Visible = false };
    private readonly CommandButton health = new() { Text = "Capture &Health", AutoSize = true, Visible = false };
    private readonly CommandButton filterDialog = new()
    {
        Text = "&Filters…",
        AutoSize = true,
        AccessibleName = "Dates, Field Filters, and Saved Searches"
    };
    private readonly CommandButton report = new()
    {
        Text = "&Bulk Export…",
        AutoSize = true,
        Visible = false,
        AccessibleName = "Export Matching Evidence"
    };
    private Query connectionScope = new("", "", false, PageCursor.Newest);
    private Query endpointScope = new("", "", false, PageCursor.Newest);
    private PathKey? selectedPath;
    private Query? reportPathScope;
    private readonly CommandButton backToPaths = new() { Text = "Bac&k to Paths", AutoSize = true, Visible = false };
    private readonly Label protocolLabel = new()
    {
        Text = "&Protocol",
        AutoSize = true,
        Anchor = AnchorStyles.Left,
        Margin = new Padding(8, 3, 4, 3)
    };
    private readonly CommandButton startService = new()
    {
        Text = "Start Serv&ice",
        AutoSize = true,
        Visible = false,
        AccessibleName = "Start the Cipherazzi Service"
    };
    private readonly CommandButton collect = new()
    {
        Text = "La&unch Collector…",
        AutoSize = true,
        Visible = false,
        AccessibleName = "Start the Collector"
    };
    private const int CollectorPollMilliseconds = 3000;
    private const int ServiceTransitionPollMilliseconds = 200;
    private const int FilterDebounceMilliseconds = 350;
    private const int JournalDebounceMilliseconds = 75;
    private const int ScrollIdleMilliseconds = 150;
    private const int CollectorExitPollMilliseconds = 500;
    private const long HttpSpyCorrelationBeforeUs = 5 * DatabaseSource.MicrosecondsPerSecond;
    private const long HttpSpyCorrelationAfterUs = DatabaseSource.MicrosecondsPerSecond;

    private readonly System.Windows.Forms.Timer collectorTimer = new() { Interval = CollectorPollMilliseconds };
    private readonly CancellationTokenSource lifetime = new();
    private int collectorRequest;
    private CollectorState? collectorState;
    private bool followService = true;
    private CancellationTokenSource? exportCancellation;
    private bool exportingHar;
    private readonly TableLayoutPanel navigation;
    private readonly CommandButton previous = CommandButton.NewerPage();
    private readonly CommandButton next = CommandButton.OlderPage();
    private readonly Label pageLabel = new()
    {
        AutoSize = true,
        Text = "No Database Connected",
        Anchor = AnchorStyles.Left,
        UseMnemonic = false
    };
    private readonly Label databaseLabel = new() { AutoEllipsis = true, Dock = DockStyle.Fill, UseMnemonic = false };
    private readonly PropertyInspector details = new();
    private readonly ToolTip hints = new() { AutoPopDelay = UiTheme.ToolTipAutoPopDelayMs };
    private readonly ViewerSettings settings;
    private readonly ColumnViews connectionViews;
    private readonly WorkspaceTabs tabs = new()
    {
        Dock = DockStyle.Fill,
        Padding = new Point(6, 6),
        AccessibleName = "Workspace Views",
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
    private long resumeLiveAt;
    private Snapshot? connectionPage;
    private string journalIdentity = "";
    private DateTime healthRefreshed;
    private CancellationTokenSource? healthCancellation;
    private bool healthLoading;
    private bool applying;
    private string diagnostics = "No Database Connected";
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
        Text = $"Cipherazzi v{typeof(MainForm).Assembly.GetName().Version!.ToString(3)} — Network Cryptography";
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
        root.StretchRow(3);
        var commands = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill,
            Margin = Padding.Empty,
            AccessibleName = "Main Commands"
        };
        var open = new CommandButton { Text = "&Connect…", AutoSize = true };
        var configure = new CommandButton { Text = "&Options…", AutoSize = true };
        var viewMenu = new CommandButton { Text = "&Views ▾", AutoSize = true, AccessibleName = "Column Views" };
        var help = new CommandButton { Text = "Help", AutoSize = true };
        live.Anchor = AnchorStyles.Left;
        live.Margin = new Padding(6, 3, 6, 3);
        commands.Controls.AddRange([open, refresh, live, backToPaths, startService, collect, report,
            viewMenu, configure, health, help]);
        databaseLabel.Text = "No Database Connected";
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
        configurationNotice.StretchColumns(0);
        var configurationWarning = new Label
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            UseMnemonic = false,
            Text = this.settings.Warning ?? "",
            AccessibleName = "Configuration Warning",
            AccessibleRole = AccessibleRole.Alert
        };
        var dismiss = new CommandButton
        {
            Text = "Dismiss",
            AutoSize = true,
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            AccessibleName = "Dismiss Configuration Warning"
        };
        dismiss.Click += (_, _) => configurationNotice.Visible = false;
        configurationNotice.Controls.Add(configurationWarning, 0, 0);
        configurationNotice.Controls.Add(dismiss, 1, 0);
        root.Controls.Add(configurationNotice, 0, 1);

        var filters = new TableLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            ColumnCount = 7,
            Margin = new Padding(0, 2, 0, 4)
        };
        filters.StretchColumns(1);
        var searchLabel = new Label { Text = "&Search", AutoSize = true, Anchor = AnchorStyles.Left };
        filters.Controls.Add(searchLabel, 0, 0);
        search.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        search.PlaceholderText = "SNI, Address, Process, Cipher, or Group";
        search.AccessibleName = "Search SNI, IP Address, or Process Name";
        search.MaxLength = Query.MaximumSearchLength;
        filters.Controls.Add(search, 1, 0);
        filters.Controls.Add(protocolLabel, 2, 0);
        protocol.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        protocol.MinimumSize = new Size(160, 0);
        protocol.AccessibleName = "Observed Protocol";
        protocol.Items.AddRange(FilterDialog.ProtocolNames);
        protocol.SelectedIndex = 0;
        filters.Controls.Add(protocol, 3, 0);
        incomplete.Anchor = AnchorStyles.Left;
        incomplete.Margin = new Padding(8, 3, 3, 3);
        filters.Controls.Add(incomplete, 4, 0);
        filters.Controls.Add(filterDialog, 5, 0);
        ConfigureSpyControls();
        filters.Controls.Add(spyControls, 6, 0);
        root.Controls.Add(filters, 0, 2);

        // Bound the displayed rows and avoid measuring every cell during live refresh.
        ResultGrid.Configure(grid, sizeToFont: false);
        grid.Name = "ConnectionsGrid";
        grid.AccessibleName = "Observed Connections";
        grid.AutoGenerateColumns = false;
        grid.VirtualMode = true;
        grid.CellValueNeeded += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= rows.Count)
                return;
            var row = rows[e.RowIndex];
            e.Value = row.Display(grid.Columns[e.ColumnIndex].Name);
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
        connectionViews = new ColumnViews(settings, grid);
        var split = UiLayout.Split(Orientation.Horizontal, new(1300, 600), 370, firstMinimum: 140);
        split.Panel1.Controls.Add(grid);
        details.AccessibleName = "Selected Observation Details";
        details.Clear("No Observation Selected");
        split.Panel2.Controls.Add(details);
        // Create investigation controls on first selection, when their source and theme are known.
        foreach (var (caption, hint, create) in new (string, string, Func<InvestigationView>?)[]
        {
            ("Connections", "Browse captured connections and inspect their cryptographic evidence.", null),
            ("Visualizations", "Explore charts of observed protocols and algorithms.",
                () => new AnalyticsView(settings, visual: true)),
            ("Analytics", "Compare counts of observed protocols, algorithms, and applications.",
                () => new AnalyticsView(settings, visual: false)),
            ("Endpoint Telemetry", "Inspect cryptographic reports from applications and providers.",
                () => new EndpointView(settings)),
            ("PQC Readiness", "Assess post-quantum cryptography use and compare migration baselines.",
                () => new ReadinessView(settings)),
            ("Certificates", "Inspect observed public certificates and their cryptographic properties.",
                () => new CertificatesView(settings)),
            ("Policies", "Evaluate captured observations against the enabled cryptographic policies.",
                () => new PoliciesView(settings)),
            ("HTTP Spy", "Read decrypted HTTP and HTTPS requests and responses recorded by the collector.",
                () => new HttpSpyView(settings)),
            ("Paths", "Follow communication between endpoints and inspect the evidence for each path.",
                () => new PathsView(settings)),
            ("LDAP Spy", "Read operations reported by a selected Windows LDAP client process.",
                () => new EndpointView(settings, ldapSpy: true))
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
        navigation.StretchColumns(2);
        navigation.Controls.Add(previous, 0, 0);
        navigation.Controls.Add(next, 1, 0);
        pageLabel.Anchor = AnchorStyles.Left;
        pageLabel.Margin = new Padding(6, 0, 0, 0);
        navigation.Controls.Add(pageLabel, 2, 0);
        root.Controls.Add(navigation, 0, 4);
        navigation.Visible = false;
        status.Text = "Checking for the Cipherazzi Service…";
        details.Clear("Connect to a database to view observations.");
        SetDatabaseControlsEnabled(false);
        Controls.Add(root);
        Controls.Add(status);

        open.Click += (_, _) => OpenDatabase();
        filterDialog.Click += (_, _) => OpenFilters();
        report.Click += async (_, _) => await TrackAsync(ExportReportAsync());
        startService.Click += async (_, _) => await TrackAsync(UpdateCollectorAsync(start: true));
        collect.Click += async (_, _) => await TrackAsync(StartCollectorAsync());
        collectorTimer.Tick += async (_, _) => await TrackAsync(Task.WhenAll(UpdateCollectorAsync(), CheckSpyAsync()));
        grid.SetEmptyState("Checking for the Cipherazzi Service…", "Looking for an active capture journal.");

        // Explain viewer commands and expose the same guidance to assistive tools.
        const string searchHint = "Search observations in the current view (Ctrl+F). Press Escape to clear the search.";
        const string protocolHint = "Filter observations by the recorded protocol. Select All Protocols to clear it.";
        hints.SetHints(
            (open, "Open an existing capture journal or replicated server database (Ctrl+O)."),
            (dismiss, "Hide the configuration warning for this session. The active settings stay in effect."),
            (refresh, "Reload the current view from the connected database (F5), including when Live is off."),
            (live, "Automatically update the current view as new observations arrive. " +
                "Clear to pause viewer updates; collection continues. Older connection pages stay paused."),
            (configure, "Choose the viewer theme, refresh interval, page size, and displayed connection columns."),
            (viewMenu, "Switch views, choose columns, or save the current column order and widths for this table."),
            (startService, "Start the installed Cipherazzi service and open its capture journal."),
            (collect, "Start the collector in its own window with the options you choose."),
            (health, "Show collector status, capture losses, inspection limits, and retention."),
            (help, "Open the installed PDF or the Cipherazzi wiki on GitHub (F1)."),
            (searchLabel, searchHint), (search, searchHint),
            (protocolLabel, protocolHint), (protocol, protocolHint),
            (incomplete, "Show only partial exchanges where the full negotiation was not observed."),
            (previous, "Show newer connections. Live updates resume on the newest page if enabled."),
            (next, "Show the next page of older connections. Live updates pause while browsing older pages."));
        configure.Click += async (_, _) =>
        {
            this.settings.Live = live.Checked;
            using var dialog = new SettingsDialog(this.settings, grid);
            if (UiLayout.ShowDialog(dialog, this) != DialogResult.OK)
                return;
            timer.Interval = this.settings.PollMilliseconds;
            connectionViews.Apply();
            ApplyTheme();
            ResetPages();
            foreach (var view in views)
                if (view is ReadinessView or CertificatesView or PoliciesView)
                    view.Reset();
            await RefreshWorkspaceAsync(clear: true);
        };
        viewMenu.ContextMenuStrip = ColumnViews.CreateMenu(viewMenu, () => ActiveView?.Tables ?? [connectionViews]);
        viewMenu.Click += (_, _) => viewMenu.ContextMenuStrip.Show(viewMenu, new Point(0, viewMenu.Height));
        refresh.Click += async (_, _) => await RefreshWorkspaceAsync();
        health.Click += (_, _) => ShowText("Capture Health", diagnostics);
        details.CertificateRequested += async hash => await TrackAsync(OpenCertificateAsync(hash));
        help.Click += (_, _) =>
        {
            // Pick up changes to the optional help feature without restarting the Viewer.
            try
            {
                var pdf = Path.Combine(AppContext.BaseDirectory, "Cipherazzi.Help.pdf");
                var target = File.Exists(pdf) ? pdf : "https://github.com/NoMoreFood/Cipherazzi/wiki";
                Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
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
                InvalidateLoad();
                refresh.Enabled = true;
            }
            OpenSelectedView();
            if (selectedPath is { } path &&
                (path.Reports ? ActiveView is not EndpointView { IsLdapSpy: false } : tabs.SelectedIndex != 0))
                ClearPath();
            viewMenu.Visible = ActiveView is null || ActiveView.Tables.Count > 0;
            PauseViews(ActiveView);
            navigation.Visible = source is not null && tabs.SelectedIndex == 0;
            UpdateInvestigationControls();
            _ = TrackAsync(CheckSpyAsync(reset: true));
            await RefreshWorkspaceAsync(clear: true);
        };
        search.TextChanged += (_, _) => DebounceFilter();
        protocol.SelectedIndexChanged += (_, _) => DebounceFilter();
        incomplete.CheckedChanged += (_, _) => DebounceFilter();
        grid.CurrentCellChanged += (_, _) => ShowSelection();
        grid.Scroll += (_, _) =>
        {
            if (!applying && live.Checked)
                resumeLiveAt = Environment.TickCount64 + ScrollIdleMilliseconds;
        };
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
                if (tabs.SelectedIndex == 0 && !pages.HasNewer)
                    await RefreshAsync(streaming: true);
                else if (tabs.SelectedIndex != 0)
                    await RefreshActiveViewAsync(false);
            }
        };
        journalDebounce.Tick += async (_, _) =>
        {
            journalDebounce.Stop();
            if (live.Checked && !pages.HasNewer && !loading && !debounce.Enabled)
                await RefreshWorkspaceAsync(streaming: true);
        };
        live.CheckedChanged += async (_, _) =>
        {
            if (!live.Checked)
            {
                InvalidateLoad();
                refresh.Enabled = true;
                PauseViews();
            }
            if (live.Checked && !pages.HasNewer)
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

            // Prevent input and visible repaints while cancellation runs.
            Hide();
            ++generation;
            lifetime.Cancel();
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
        UiLayout.TrackTextMetrics(this, UpdateTextMetrics);
        UiTheme.Apply(this, this.settings.Theme);
        Shown += async (_, _) =>
        {
            var desktop = Screen.FromControl(this).WorkingArea;
            Size = new Size(Math.Min(Width, desktop.Width), Math.Min(Height, desktop.Height));
            if (initialSource is not null)
                await ConnectAsync(initialSource);
            if (closing)
                return;
            if (onReady is not null)
                await onReady(this);
            else
            {
                timer.Start();
                await TrackAsync(UpdateCollectorAsync());
            }
        };
    }

    protected override bool ProcessCmdKey(ref Message message, Keys keyData)
    {
        if (keyData == (Keys.Control | Keys.F) && search.Enabled && search.Visible)
        {
            search.Select();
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

    private bool EndpointScope => ActiveView is EndpointView or PathsView { Reports: true };
    private bool LdapSpyScope => ActiveView is EndpointView { IsLdapSpy: true };

    private void UpdateInvestigationControls()
    {
        protocol.Visible = protocolLabel.Visible = incomplete.Visible =
            !EndpointScope && ActiveView is not (CertificatesView or HttpSpyView);
        filterDialog.Visible = !LdapSpyScope && ActiveView is not (CertificatesView or HttpSpyView);
        UpdateReportAction();
        search.PlaceholderText = ActiveView switch
        {
            EndpointView { IsLdapSpy: true } => "Operation, Process, Server, or Search Filter",
            _ when EndpointScope => "Provider, Event, Peer, or Cipher",
            HttpSpyView => "Host, Header, Body, Process; header:x-api, body:error, status:4xx",
            CertificatesView => "Subject, Issuer, SAN, Fingerprint, Computer, or Application",
            _ => "SNI, Address, Process, Cipher, or Group"
        };
    }

    private Query CurrentQuery()
    {
        var reports = EndpointScope;
        var scope = LdapSpyScope ? new Query("", "", false, PageCursor.Newest)
        {
            Conditions = [new(ObservationField.Provider, FilterComparison.Equals, Insights.LdapClientProvider)]
        } : reports ? reportPathScope ?? endpointScope : connectionScope;
        return scope with
        {
            Search = search.Text.Trim(),
            Protocol = reports ? scope.Protocol : protocol.SelectedIndex == 0 ? "" : protocol.Text,
            Incomplete = !reports && incomplete.Checked,
            SelectedPath = selectedPath,
            Before = pages.Cursor,
            PageSize = settings.PageSize,
            IncludeHttp = settings.ShowHttp,
            IncludeLoopback = settings.ShowLoopback
        };
    }

    private void OpenFilters()
    {
        var target = EndpointScope ? InvestigationTarget.Endpoints : InvestigationTarget.Connections;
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
        if (reportPathScope is not null && target == InvestigationTarget.Endpoints)
            reportPathScope = query.CopyScope();
        else if (target == InvestigationTarget.Endpoints)
            endpointScope = query.CopyScope();
        else
        {
            connectionScope = query.CopyScope();
            FilterDialog.SelectProtocol(protocol, query.Protocol);
            incomplete.Checked = query.Incomplete;
        }
        search.Text = query.Search;
        DebounceFilter();
        UpdateFilterHint();
    }

    private void UpdateFilterHint()
    {
        var query = CurrentQuery();
        var text = $"{query.Conditions.Count} Field Conditions" +
            (query.HasDateRange ? " · Explicit Dates (UTC)" : "") +
            ". Set dates and field conditions, or load a saved search.";
        hints.SetToolTip(filterDialog, text);
        filterDialog.AccessibleDescription = text;
        filterDialog.Text = query.HasAdvancedFilters ? "&Filters… *" : "&Filters…";
    }

    private void ShowCollectorState(CollectorState state)
    {
        collectorState = state;
        startService.Visible = state == CollectorState.Stopped;
        collect.Visible = state is CollectorState.Absent or CollectorState.Stopped;
        collectorTimer.Interval = state is CollectorState.Starting or CollectorState.Stopping ?
            ServiceTransitionPollMilliseconds : CollectorPollMilliseconds;
        if (source is not null)
            return;

        // Put the quickest way to start monitoring in the empty workspace.
        var (title, message) = state switch
        {
            CollectorState.Stopped => ("Cipherazzi Service Stopped",
                "Start the service to resume monitoring or launch the collector with your own settings."),
            CollectorState.Starting => ("Starting Cipherazzi Service…", "Waiting for the capture journal."),
            CollectorState.Stopping => ("Stopping Cipherazzi Service…", "Waiting for capture to finish."),
            CollectorState.Running => ("Opening Capture Journal…", "Connecting to the Cipherazzi service journal."),
            CollectorState.Standalone => ("Collector Running", "Connect to the journal the collector is writing."),
            _ => ("Start Monitoring", "Launch the collector to start a capture or connect to an existing database.")
        };
        if (state == CollectorState.Stopped)
            grid.SetEmptyState(title, message, "Start Service", startService.PerformClick);
        else if (state == CollectorState.Absent)
            grid.SetEmptyState(title, message, "Launch Collector…", collect.PerformClick);
        else
            grid.SetEmptyState(title, message, "Connect…", OpenDatabase);
        status.ForeColor = UiTheme.Foreground;
        status.Text = collect.Visible ? "Use Connect to open an existing journal or server database." : message;
    }

    private async Task UpdateCollectorAsync(bool start = false)
    {
        // A toolbar action supersedes any outstanding background check.
        collectorTimer.Stop();
        var request = ++collectorRequest;
        var previousSource = source;
        try
        {
            if (start)
            {
                ShowCollectorState(CollectorState.Starting);
                status.ForeColor = UiTheme.Foreground;
                status.Text = "Starting the Cipherazzi Service…";
                await Task.Run(CollectorStatus.StartService);
            }
            var current = await Task.Run(CollectorStatus.Probe);
            if (closing || request != collectorRequest)
                return;
            var changed = current.State != collectorState;
            var failed = collectorState == CollectorState.Starting && current.State == CollectorState.Stopped;
            if (changed)
                ShowCollectorState(current.State);
            if (failed)
                throw new InvalidOperationException("Check the Cipherazzi service log for startup errors.");
            if (start && ReferenceEquals(source, previousSource) &&
                current.State is CollectorState.Starting or CollectorState.Running)
                followService = true;

            // Windows reports Running after the collector has opened its journal. Respect explicit connections.
            if (!followService || current.State != CollectorState.Running || !changed)
                return;
            var journal = await Task.Run(current.Journal);
            if (closing || request != collectorRequest || !followService)
                return;
            await ConnectAsync(DatabaseSource.Sqlite(journal), service: true);
        }
        catch (Exception error)
        {
            if (closing || request != collectorRequest)
                return;
            var opening = collectorState == CollectorState.Running;
            if (start && collectorState == CollectorState.Starting)
                ShowCollectorState(CollectorState.Stopped);
            var cancelled = error is Win32Exception win32 && CollectorLauncher.WasCancelled(win32);
            status.ForeColor = cancelled ? UiTheme.Foreground : UiTheme.Error;
            var problem = opening ? "Could not open the service journal. " :
                start ? "The service could not be started. " : "Could not check the Cipherazzi service. ";
            status.Text = cancelled ? "Service start cancelled." :
                problem + error.GetBaseException().Message;
            if (opening)
                collectorState = null;
            if (source is null && collectorState is null)
                grid.SetEmptyState("Service Unavailable", status.Text, "Connect…", OpenDatabase);
        }
        finally
        {
            if (!closing && request == collectorRequest)
                collectorTimer.Start();
        }
    }

    private async Task StartCollectorAsync()
    {
        if (CollectorLauncher.Locate() is not { } collector)
        {
            status.ForeColor = UiTheme.Error;
            status.Text = "Cipherazzi.Collector.exe was not found beside the Viewer or in the Windows system folder.";
            return;
        }
        var connected = source is { Provider: DatabaseProvider.Sqlite } ? source.FilePath : null;
        var defaultJournal = CollectorStatus.DefaultJournal;
        using var dialog = new CollectorDialog(connected ?? defaultJournal, collector, defaultJournal) { Font = Font };
        UiTheme.Apply(dialog, settings.Theme);
        if (dialog.ShowDialog(this) != DialogResult.OK || dialog.Options is not { } options || !collect.Visible)
            return;
        status.ForeColor = UiTheme.Foreground;
        status.Text = "Starting Collector…";
        CollectorRun run;
        try { run = CollectorLauncher.Start(options, collector); }
        catch (Win32Exception error) when (CollectorLauncher.WasCancelled(error))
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
        using (run)
        {
            var started = run.Process;
            ++collectorRequest;
            collectorTimer.Stop();
            collectorState = null;
            startService.Visible = collect.Visible = false;
            var previousSource = source;

            // A newly created SQLite file can still be empty until the collector signals readiness.
            if (source is null)
                grid.SetEmptyState("Starting Collector…", "Waiting for the capture journal.");
            try { await CollectorLauncher.WaitForCaptureAsync(options, started, lifetime.Token); }
            catch (OperationCanceledException) when (closing) { return; }
            catch (Exception error)
            {
                await UpdateCollectorAsync();
                status.ForeColor = UiTheme.Error;
                status.Text = started.HasExited && started.ExitCode != 0 ? run.Failure() : error.Message;
                if (source is null && collect.Visible)
                    grid.SetEmptyState("Collector Could Not Start", status.Text,
                        "Launch Collector…", collect.PerformClick);
                return;
            }
            finally
            {
                if (!closing)
                    collectorTimer.Start();
            }
            if (closing)
                return;
            if (ReferenceEquals(source, previousSource))
                await ConnectAsync(DatabaseSource.Sqlite(options.Journal));

            // Keep failures visible after the collector's console closes; closing the viewer leaves capture running.
            while (!closing && !started.HasExited)
                await Task.Delay(CollectorExitPollMilliseconds);
            if (!closing)
            {
                await UpdateCollectorAsync();
                if (started.ExitCode != 0)
                {
                    status.ForeColor = UiTheme.Error;
                    status.Text = run.Failure();
                }
            }
        }
    }

    private void UpdateReportAction()
    {
        report.Visible = exportCancellation is not null || source is not null &&
            (tabs.SelectedIndex == 0 || ActiveView is EndpointView or PoliciesView or HttpSpyView);
        report.Enabled = source is not null;
        var har = exportCancellation is null ? ActiveView is HttpSpyView : exportingHar;
        report.Text = exportCancellation is null ? har ? "&Export HAR…" : "&Bulk Export…" :
            har ? "Cancel HAR &Export" : "Cancel &Bulk Export";
        report.AccessibleName = har ? "Export Matching HTTP Spy Messages as HAR" : "Export Matching Evidence";
        hints.SetHints((report, exportCancellation is not null ? "Cancel the export in progress." :
            har ? "Save all matching decoded messages as a HAR file. It may contain sensitive headers and bodies." :
            "Export all matching results across pages to a CSV or JSON Lines file."));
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
                Filter = "HAR Files (*.har)|*.har",
                DefaultExt = "har",
                FileName = "Cipherazzi-httpspy.har",
                Title = "Export Matching HTTP Spy Messages as HAR"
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
            Filter = "CSV Files (*.csv)|*.csv|JSON Lines (*.jsonl)|*.jsonl",
            DefaultExt = "csv",
            FileName = "Cipherazzi-" + kind.ToString().ToLowerInvariant() + ".csv",
            Title = "Export All Matching " + kind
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
        var rules = settings.SnapshotPolicies();
        return await RunExportAsync(path, "Matching Evidence", "Rows", false, (progress, token) =>
            Task.Run(() => ReportExport.Write(selected, query, kind, path, rules, token, progress), token));
    }

    // Exports the decoded HTTP Spy messages matching the current search.
    internal async Task<long?> ExportHarAsync(string path)
    {
        if (source is not { } selected || exportCancellation is not null)
            return null;
        var text = search.Text.Trim();
        return await RunExportAsync(path, "HTTP Spy Messages", "Messages", true, async (progress, token) =>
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
                status.Text = $"Exported {count:N0} {unit.ToLowerInvariant()} to {Path.GetFileName(path)}.";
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

    private void ClearPath()
    {
        selectedPath = null;
        reportPathScope = null;
        backToPaths.Visible = false;
        ResetPages();
    }

    private void ClearFilters()
    {
        // The spy tabs only expose Search. Their empty-state action must preserve other investigations.
        if (LdapSpyScope || ActiveView is HttpSpyView)
        {
            search.Clear();
            return;
        }

        // Clear the active investigation's shared filters through the ordinary refresh path.
        ClearPath();
        search.Clear();
        if (EndpointScope)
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
        if (view is PathsView paths)
        {
            backToPaths.Click += (_, _) => tabs.SelectedTab = tab;
            paths.EvidenceChanged += UpdateInvestigationControls;
            paths.RecordsRequested += path =>
            {
                // All Evidence applies the same connection filters to both sources. Preserve those filters
                // when opening a report without overwriting the independent endpoint investigation.
                reportPathScope = path.Reports && paths.Combined ? CurrentQuery() : null;
                selectedPath = path;
                ResetPages();
                backToPaths.Visible = true;
                hints.SetHints((backToPaths, $"Showing only the selected path on {path.Computer}. " +
                    "Return to the diagram to browse other paths."));
                tabs.SelectedIndex = path.Reports ? 3 : 0;
            };
        }
        if (view is HttpSpyView httpSpy)
            httpSpy.ConnectionRequested += row =>
            {
                tabs.SelectedIndex = 0;
                var query = new Query("", "", false, PageCursor.Newest)
                {
                    FromUs = Math.Max(0, row.FlowStartedUs - HttpSpyCorrelationBeforeUs),
                    ToUs = Math.Min(DatabaseSource.MaximumTimeUs, row.StartedUs + HttpSpyCorrelationAfterUs),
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
        {
            policies.ExampleRequested += example =>
            {
                var endpoint = example.EndpointEventId.Length > 0;
                tabs.SelectedIndex = endpoint ? 3 : 0;
                var query = new Query("", "", false, PageCursor.Newest)
                {
                    Conditions = endpoint ?
                        [new(ObservationField.EventId, FilterComparison.Equals, example.EndpointEventId)] :
                        [new(ObservationField.CaptureId, FilterComparison.Equals, example.RunId),
                         new(ObservationField.FlowId, FilterComparison.Equals,
                             example.FlowId.ToString(System.Globalization.CultureInfo.InvariantCulture))]
                };
                ApplyFilters(query, endpoint ? InvestigationTarget.Endpoints : InvestigationTarget.Connections);
            };
            policies.PoliciesChanged += async () =>
            {
                views.OfType<ReadinessView>().FirstOrDefault()?.Reset();
                await RefreshWorkspaceAsync(clear: true);
            };
        }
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
        var token = ViewCancellation.Restart(ref healthCancellation);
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
        status.Text = health.Health.Replace("Latest Session:", "Capture Session:", StringComparison.Ordinal) +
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

    private void InvalidateLoad()
    {
        ++generation;
        cancellation?.Cancel();
        loading = false;
    }

    private void DebounceFilter()
    {
        // A changed filter invalidates in-flight results immediately, before the debounced query starts.
        InvalidateLoad();
        ResetPages();
        rows = [];
        grid.RowCount = 0;
        grid.SetEmptyState("Filtering Connections…", "Updating observations for the selected filters.");
        previous.Enabled = next.Enabled = false;
        details.Clear("Filtering Observations…");
        detailKey = "";
        detailCancellation?.Cancel();
        foreach (var view in views)
            view.Reset();
        status.Text = "Filtering Observations…";
        debounce.Stop();
        debounce.Start();
        UpdateFilterHint();
    }

    // Keep field captions readable while the filters are unavailable.
    private void SetDatabaseControlsEnabled(bool enabled)
    {
        refresh.Enabled = live.Enabled = health.Enabled = enabled;
        search.Enabled = protocol.Enabled = incomplete.Enabled = filterDialog.Enabled = enabled;
    }

    internal Task ConnectAsync(DatabaseSource selected, bool service = false)
    {
        exportCancellation?.Cancel();
        ClearPath();
        source = selected;
        _ = TrackAsync(CheckSpyAsync(reset: true));
        followService = service;
        healthCancellation?.Cancel();
        healthLoading = false;
        healthRefreshed = default;
        diagnostics = "Loading Capture Health…";
        refresh.Visible = live.Visible = health.Visible = true;
        navigation.Visible = tabs.SelectedIndex == 0;
        SetDatabaseControlsEnabled(true);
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
        return RefreshWorkspaceAsync(clear: true);
    }

    private async void OpenDatabase()
    {
        using var dialog = new ConnectionDialog(source) { Font = Font };
        UiTheme.Apply(dialog, settings.Theme);
        if (dialog.ShowDialog(this) != DialogResult.OK || dialog.Source is null)
            return;
        await ConnectAsync(dialog.Source);
    }

    private ConnectionRow? SelectedRow => grid.CurrentRow is { Index: >= 0 } current && current.Index < rows.Count ?
        rows[current.Index] : null;

    private void UpdatePageLabel()
    {
        var unit = rows.Count == 1 ? "Observation" : "Observations";
        pageLabel.Text = $"Page {pages.PageNumber}  •  {rows.Count:N0} {unit}  •  " +
            (pages.HasNewer ? "Viewer Updates: Historical Page" : live.Checked ? "Viewer Updates: Live" :
                "Viewer Updates: Paused");
    }

    private Task RefreshAsync(bool clear = false, bool streaming = false) =>
        TrackAsync(LoadConnectionsAsync(clear, streaming));

    private bool DeferLiveRefresh()
    {
        if (Environment.TickCount64 >= resumeLiveAt && !grid.ScrollBarCaptured)
            return false;

        // Coalesce pending changes into one fresh read when the reader stops scrolling.
        journalDebounce.Start();
        return true;
    }

    private async Task LoadConnectionsAsync(bool clear, bool streaming)
    {
        if (source is null || IsDisposed || closing || tabs.SelectedIndex != 0 || streaming && DeferLiveRefresh())
            return;
        var token = ViewCancellation.Restart(ref cancellation);
        var current = ++generation;
        loading = true;
        if (!streaming)
        {
            refresh.Enabled = previous.Enabled = next.Enabled = false;
            status.Text = "Loading Observations…";
        }
        if (clear)
        {
            connectionPage = null;
            rows = [];
            grid.RowCount = 0;
            grid.SetEmptyState("Loading Connections…", "Reading observations from the connected database.");
            details.Clear("Loading Observations…");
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

            // Scrolling can start while the background read is in progress.
            if (current != generation || IsDisposed || streaming && (!live.Checked || DeferLiveRefresh()))
                return;
            if (health is not null)
                ApplyHealth(health);
            if (snapshot is null)
                return;

            // A replacement journal has its own row identities and pagination cursors.
            if (journalIdentity.Length > 0 && journalIdentity != snapshot.Stamp.Identity)
            {
                var historical = pages.HasNewer;
                ResetPages();
                rows = [];
                grid.RowCount = 0;
                detailKey = "";
                detailCancellation?.Cancel();
                details.Clear("No Observation Selected");
                if (historical)
                {
                    await RefreshAsync(clear: true);
                    return;
                }
            }

            if (previousPage is null || !ReferenceEquals(previousPage.Rows, rows) || !UpdateLiveRows(snapshot.Rows))
            {
                // Apply a bounded window in place so selection and the reader's scroll position survive new arrivals.
                var selected = SelectedRow;
                var position = grid.FindPosition(rows, snapshot.Rows, row => row.Identity);
                var horizontalOffset = grid.HorizontalScrollingOffset;
                applying = true;
                rows = snapshot.Rows;
                grid.RowCount = rows.Count;
                grid.SetEmptyState("No Matching Connections",
                    "Clear filters or include partial exchanges to broaden the view.",
                    "Clear Filters", ClearFilters);
                if (position.Selected >= 0)
                    grid.RestoreCurrentRow(position.Selected);
                else if (selected is not null)
                    grid.CurrentCell = null;
                if (rows.Count != 0)
                    grid.FirstDisplayedScrollingRowIndex = Math.Max(0, position.FirstVisible);
                grid.HorizontalScrollingOffset = horizontalOffset;
                grid.Invalidate();
                applying = false;
                if (selected is null || !ReferenceEquals(selected, SelectedRow))
                    ShowSelection();
            }
            connectionPage = snapshot;
            journalIdentity = snapshot.Stamp.Identity;
            pages.UpdateButtons(previous, next, snapshot.HasMore);
            UpdatePageLabel();
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (current != generation || IsDisposed)
                return;
            connectionPage = null;
            status.ForeColor = UiTheme.Error;
            status.Text = streaming ? "Database Query Failed · Retrying…" : "Database query failed. Refresh to retry.";
            diagnostics = error.Message;
            if (clear)
            {
                details.Clear(error.Message);
                pageLabel.Text = "No Observations";
                grid.SetEmptyState("Connections Unavailable", "Check the database connection and refresh to retry.",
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
            if (!ReferenceEquals(rows[index], updated[index]) && rows[index].Identity != updated[index].Identity)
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
            details.Clear(rows.Count == 0 ? "No Matching Observations" : "No Observation Selected");
            return;
        }
        var key = $"{source?.CacheKey}:{row.Identity}:{string.Join('|', row.Certificates)}";
        if (key == detailKey)
        {
            details.ShowObservation(row, certificateProperties, row.Certificates);
            return;
        }
        detailKey = key;
        certificateProperties = [];
        var token = ViewCancellation.Restart(ref detailCancellation);
        details.ShowObservation(row, certificateProperties, []);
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
            properties = [new("Certificates", "Read Status", error.Message)];
        }
        if (IsDisposed || key != detailKey || token.IsCancellationRequested || SelectedRow is not { } current ||
            current.Identity != row.Identity)
            return;
        certificateProperties = properties;
        details.ShowObservation(current, certificateProperties, current.Certificates);
    }

    private async Task OpenCertificateAsync(string hash)
    {
        if (details.CertificateBusy || SelectedRow is not { } row || source is not { } selectedSource)
            return;
        details.CertificateBusy = true;
        status.Text = "Loading Public Certificate Data…";
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(
            detailCancellation?.Token ?? CancellationToken.None);
        cancellation.CancelAfter(UiTheme.CertificateLoadTimeout);
        try
        {
            // Read and validate the linked certificate without blocking selection or collection.
            var der = await Task.Run(() => CertificateInventory.ReadDer(selectedSource, hash, cancellation.Token),
                cancellation.Token);
            if (closing || IsDisposed || source != selectedSource || SelectedRow?.Identity != row.Identity ||
                cancellation.IsCancellationRequested)
                return;
            CertificatesView.DisplayCertificate(der, Handle);
            if (!closing && !IsDisposed && source == selectedSource)
                status.Text = "Public certificate opened.";
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (!closing && !IsDisposed && source == selectedSource && SelectedRow?.Identity == row.Identity)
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
            AutoScaleMode = AutoScaleMode.Dpi,
            AutoScaleDimensions = new SizeF(UiTheme.DefaultDpi, UiTheme.DefaultDpi),
            ShowInTaskbar = false,
            ClientSize = new Size(820, 510),
            MinimumSize = new Size(600, 360),
            StartPosition = FormStartPosition.CenterParent,
            Padding = new Padding(16),
            MinimizeBox = false,
            MaximizeBox = false
        };
        UiLayout.ShowPreviewContent(dialog, new TextBox
        {
            AccessibleName = title,
            Text = text.ReplaceLineEndings(),
            Multiline = true,
            ReadOnly = true,
            SelectionStart = 0,
            Dock = DockStyle.Fill,
            ScrollBars = ScrollBars.Vertical,
            Margin = Padding.Empty
        }, "Review collector status, packet losses, inspection limits and retention. " +
            "Select text and press Ctrl+C to copy it.");
        UiTheme.Apply(dialog, settings.Theme);
        UiLayout.ShowDialog(dialog, this);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            timer.Dispose();
            collectorTimer.Dispose();
            lifetime.Dispose();
            debounce.Dispose();
            journalDebounce.Dispose();
            hints.Dispose();
            journalWatcher?.Dispose();
            ViewCancellation.Release(ref cancellation);
            ViewCancellation.Release(ref healthCancellation);
            ViewCancellation.Release(ref detailCancellation);
            SystemEvents.UserPreferenceChanged -= OnSystemThemeChanged;
        }
        base.Dispose(disposing);
    }
}

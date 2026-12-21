namespace Cipherazzi.Viewer;

internal sealed class PathsView : JournalView
{
    private readonly ChoiceBox evidence = new() { AutoSize = true, AccessibleName = "Path Evidence" };
    private readonly ChoiceBox sort = new() { AutoSize = true, AccessibleName = "Path Order" };
    private readonly CommandButton all = new() { Text = "&All Addresses", AutoSize = true, Visible = false };
    private readonly CommandButton open = new() { Text = "&View Connections", AutoSize = true, Visible = false };
    private readonly CommandButton previous = new() { Text = "Previous Pa&ge", AutoSize = true, Visible = false };
    private readonly CommandButton next = new() { Text = "&Next Page", AutoSize = true, Visible = false };
    private readonly PathDiagram diagram = new();
    private readonly EmptyState empty = new();
    private readonly TableLayoutPanel details = new() { ColumnCount = 3, AutoSize = true, Dock = DockStyle.Fill };
    private readonly EvidenceCard observation = new("Selected Path", singleLine: true);
    private readonly EvidenceCard algorithms = new("Cipher and Keys", singleLine: true);
    private readonly EvidenceCard outcome = new("Evidence", singleLine: true);
    private readonly Label summary = new() { AutoSize = true, Dock = DockStyle.Fill, UseMnemonic = false };
    private string address = "";
    private int page;
    internal bool Reports => evidence.SelectedIndex == 1;
    internal event Action? EvidenceChanged;
    internal event Action<PathKey>? RecordsRequested;

    public PathsView(ViewerSettings settings) : base(settings)
    {
        var root = ResultsLayout(4, contentRow: 2);
        var tools = Toolbar();
        evidence.Items.AddRange(["Connections", "Endpoint Reports"]);
        sort.Items.AddRange(["Observations", "Left Endpoint", "Right Endpoint", "Last Seen"]);
        evidence.SelectedIndex = sort.SelectedIndex = 0;
        evidence.AutoFitItems();
        sort.AutoFitItems();
        tools.Controls.Add(Choice("&Evidence", evidence,
            "Explore captured connections or provider reports. Each source uses its own filters and counts."));
        tools.Controls.Add(Choice("Sort &By", sort,
            "Order all paths by frequency, endpoint address, or the most recent observation."));
        tools.Controls.AddRange([all, open]);
        root.Controls.Add(tools, 0, 0);
        summary.Margin = new Padding(4, 4, 12, 4);
        summary.TextAlign = ContentAlignment.MiddleLeft;
        ConfigureJournalStatus("");
        root.Controls.Add(PageToolbar(previous, next, summary), 0, 1);
        var content = new Panel { Dock = DockStyle.Fill, Margin = Padding.Empty };
        content.Controls.Add(diagram);
        content.Controls.Add(empty);
        empty.BringToFront();
        root.Controls.Add(content, 0, 2);
        details.StretchColumns(0, 1, 2);
        details.Controls.Add(observation, 0, 0);
        details.Controls.Add(algorithms, 1, 0);
        details.Controls.Add(outcome, 2, 0);
        root.Controls.Add(details, 0, 3);
        Controls.Add(root);
        Hints.SetHints((all, "Show every address within the current filters (Escape in the diagram)."),
            (open, "Open the records for just this path, keeping the active filters (Enter in the diagram)."));

        // Changing evidence switches between the connection and endpoint investigation scopes.
        evidence.SelectedIndexChanged += (_, _) =>
        {
            open.Text = Reports ? "&View Reports" : "&View Connections";
            EvidenceChanged?.Invoke();
            RequestRefresh();
        };
        sort.SelectedIndexChanged += (_, _) => ChangePage(0);
        previous.Click += (_, _) => ChangePage(page - 1);
        next.Click += (_, _) => ChangePage(page + 1);
        all.Click += (_, _) => Follow("");
        open.Click += (_, _) =>
        {
            if (diagram.Selected is { } path)
                RecordsRequested?.Invoke(path.Key);
        };
        diagram.SelectionChanged += ShowSelection;
        diagram.OpenRequested += open.PerformClick;
        diagram.AddressRequested += Follow;
        ClearResult();
    }

    protected override string ScopeKey => $"{Reports}|{Settings.PageSize}";
    protected override bool HoldsPage => page > 0;
    protected override bool PagedByJournal => true;

    public override void Reset()
    {
        address = "";
        page = 0;
        base.Reset();
    }

    private void Follow(string value)
    {
        if (address == value)
            return;
        address = value;
        ChangePage(0);
    }

    private void ChangePage(int number)
    {
        page = number;
        ClearResult();
        RequestRefresh();
    }

    protected override Func<DbConnection, CancellationToken, object> PrepareRead(DatabaseSource source, Query query)
    {
        var order = (PathOrder)sort.SelectedIndex;
        var reports = Reports;
        var focus = address;
        var number = page;
        return (connection, token) => PathPage.Read(source, query, reports, focus, order, number, token, connection);
    }

    protected override void ClearResult()
    {
        diagram.ShowPaths(null);
        summary.Text = "";
        previous.Visible = next.Visible = false;
        all.Visible = address.Length > 0;
        empty.Visible = true;
        if (Source is null)
            empty.Set("Explore Communication Paths", "Connect to a journal or shared database.", "Connect…", Connect);
        else
            empty.Set("Loading Paths…", "Grouping observations across the selected scope.");
    }

    protected override void ShowLoading() => Status.Text = "Loading communication paths…";

    protected override void ShowError(Exception error)
    {
        ClearResult();
        empty.Set("Paths Unavailable", "Check the database connection and refresh to retry.",
            "Refresh", RequestRefresh);
        Status.Text = error.Message;
    }

    protected override void ApplyResult(object result)
    {
        var data = (PathPage)result;
        if (data.Paths == 0 && page > 0)
        {
            // Retention can remove the last page while a reader is browsing the journal.
            ChangePage(0);
            return;
        }
        diagram.ShowPaths(data);
        empty.Visible = data.Paths == 0;
        empty.Set("No Matching Paths", Reports ? "Choose reports with a recorded peer or clear the current filters." :
            "Clear the current filters or choose a different evidence source.",
            "Clear Filters", ClearFilters);
        var first = (long)page * Settings.PageSize;
        var last = first + data.Rows.Count;
        previous.Visible = next.Visible = data.Paths > Settings.PageSize;
        previous.Enabled = page > 0;
        next.Enabled = last < data.Paths;
        var scope = address.Length > 0 ? $" · Address {address}" : "";
        var unit = Reports ? "reports" : "observations";
        var range = data.Paths > Settings.PageSize ? $"{first + 1:N0}–{last:N0} of " : "";
        summary.Text = $"{data.Observations:N0} {unit}  ·  {range}{data.Paths:N0} paths{scope}";
        Status.Text = data.Paths == 0 ? "" : "Line width shows count. Click an address to follow it.";
    }

    private void ShowSelection()
    {
        var path = diagram.Selected;
        details.Visible = open.Visible = path is not null;
        if (path is null)
        {
            diagram.AccessibleDescription = "";
            return;
        }

        // Bound the evidence strip independently of arbitrary names, algorithms, and provider messages.
        static string Value(string? text) => text is null ? "Multiple Values" : EvidenceLabels.Format(text);
        void Show(EvidenceCard card, string title, string value)
        {
            card.Set(title.ReplaceLineEndings(" "), value.ReplaceLineEndings(" "));
            foreach (Control label in card.Controls)
                Hints.SetToolTip(label, title + "\n" + value);
        }
        var key = path.Key;
        var role = key.LocalRole switch { "server" => "Server", "client" => "Client", _ => "Unknown" };
        var flags = Reports ? $"{path.Alerts:N0} failed · Local role {role}" :
            $"{path.Alerts:N0} alerts · {path.Partial:N0} partial · {path.Unencrypted:N0} unencrypted";
        var range = EvidenceLabels.NotObserved;
        if (path.FirstUs is > 0 and <= DatabaseSource.MaximumTimeUs &&
            path.LastUs is > 0 and <= DatabaseSource.MaximumTimeUs)
        {
            var first = DatabaseSource.FromUnixMicroseconds(path.FirstUs).ToLocalTime();
            var last = DatabaseSource.FromUnixMicroseconds(path.LastUs).ToLocalTime();
            range = $"{first:yyyy-MM-dd HH:mm:ss}";
            if (range != $"{last:yyyy-MM-dd HH:mm:ss}")
                range += first.Date == last.Date ? $" – {last:HH:mm:ss}" : $" – {last:yyyy-MM-dd HH:mm:ss}";
        }
        Show(observation, $"Collector {Value(key.Computer)}", range);
        Show(algorithms, Value(path.Cipher), Value(path.KeyExchange));
        Show(outcome, flags, Value(path.Confirmation));
        diagram.AccessibleDescription = $"{key.SourceProcess} {key.SourceAddress}, {key.Protocol} {key.Transport}, " +
            $"{key.Peer} {key.DestinationAddress} {key.Port} {key.ServerProcess}, {path.Count:N0} records. " +
            "Use Up and Down to select, Left or Right to follow an address, and Enter to open the records.";
    }
}

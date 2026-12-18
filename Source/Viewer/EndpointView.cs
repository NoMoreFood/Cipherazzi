namespace Cipherazzi.Viewer;

internal sealed class EndpointView : JournalView
{
    private readonly ResultGrid grid = new() { Name = "EndpointGrid", AccessibleName = "Endpoint Telemetry Events" };
    private readonly PropertyInspector details = new();
    private readonly CommandButton previous = CommandButton.NewerPage();
    private readonly CommandButton next = CommandButton.OlderPage();
    private readonly PageNavigator<(long Time, string Id)> pages = new((long.MaxValue, "\uffff"));
    private List<EndpointRow> rows = [];

    public EndpointView(ViewerSettings settings) : base(settings)
    {
        ConfigureJournalStatus("No Endpoint Events Loaded");
        var root = ResultsLayout(2, contentRow: 0);
        root.Controls.Add(PageToolbar(previous, next), 0, 1);
        ConfigureJournalGrid(grid,
            ("Time", "Observed", 155), ("Provider", "Provider", 145), ("Kind", "Event", 160),
            ("Result", "Endpoint Evidence", 280), ("Pid", "Emitting PID", 100), ("Peer", "Peer", 180),
            ("Protocol", "Protocol", 85), ("Cipher", "Cipher", 240), ("Certificate", "Certificate ID", 170));
        ConfigureColumns(grid);
        var split = UiLayout.Split(Orientation.Horizontal, new(1200, 600), 340);
        split.Panel1.Controls.Add(grid);
        split.Panel2.Controls.Add(details);
        root.Controls.Add(split, 0, 0);
        Controls.Add(root);
        grid.SetEmptyState("No Endpoint Reports Loaded", "Connect to a capture with endpoint telemetry.",
            "Connect…", Connect);
        pages.BindButtons(previous, next, () => rows, row => (row.TimestampUs, row.Id), RequestRefresh);
        grid.CurrentCellChanged += (_, _) => Selection();
        details.Clear("No endpoint event selected.");
    }

    protected override string ScopeKey => Settings.PageSize.ToString();
    protected override bool HoldsPage => pages.HasNewer;
    protected override bool PagedByJournal => true;
    protected override void ShowLoading() => Status.Text = "Loading endpoint events…";

    private void Selection()
    {
        if (grid.CurrentRow is not { Index: >= 0 } selected || selected.Index >= rows.Count)
            return;
        var row = rows[selected.Index];
        details.Show(row.Id, row.Provider + " · " + row.Kind, row.Properties);
    }

    public override void Reset()
    {
        pages.Reset();
        base.Reset();
        ShowLoading();
    }

    protected override void ClearResult()
    {
        rows.Clear();
        grid.Rows.Clear();
        grid.SetEmptyState("Loading Endpoint Reports…", "Reading reported events from the connected database.");
        previous.Enabled = next.Enabled = false;
        details.Clear("Loading endpoint telemetry…");
    }

    protected override Func<DbConnection, CancellationToken, object> PrepareRead(DatabaseSource source, Query query)
    {
        var (time, id) = pages.Cursor;
        return (connection, token) => Insights.ReadEvents(source, query, time, id, 0, token, connection);
    }

    protected override void ApplyResult(object result)
    {
        var page = (EndpointPage)result;
        var position = grid.FindPosition(rows, page.Rows, static row => row.Id);
        rows = page.Rows;
        grid.Rows.Clear();
        foreach (var row in rows)
            grid.Rows.Add(JournalTime(row.TimestampUs), row.Provider, row.Kind, row.Result,
                row.Pid == "0" ? EvidenceLabels.NotObserved : row.Pid, row.Peer, row.Protocol, row.Cipher,
                row.CertificateId);
        grid.RestorePosition(position);
        pages.UpdateButtons(previous, next, page.HasMore);
        Status.Text = $"{rows.Count:N0} events · page {pages.PageNumber} · " +
            "Provider reports; correlation shown in connection details";
        grid.SetEmptyState("No Matching Endpoint Reports",
            "Clear the search filter. If no reports are recorded, inspect capture coverage and telemetry setup.",
            "Clear Search", ClearFilters);
        if (rows.Count == 0)
            details.Clear("No matching endpoint events.");
        else
            Selection();
    }

    // Keep the current page and its rows so an interrupted journal can recover in place.
    protected override void ShowError(Exception error)
    {
        Status.Text = "Endpoint events unavailable. " + error.Message;
        grid.SetEmptyState("Endpoint Reports Unavailable", "Check the connection and refresh to retry.",
            "Refresh", RequestRefresh);
    }

    public override void Pause()
    {
        base.Pause();
        Status.Text = "Viewer Updates: paused";
    }
}

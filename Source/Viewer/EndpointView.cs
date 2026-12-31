namespace Cipherazzi.Viewer;

internal sealed class EndpointView : JournalView
{
    private readonly ResultGrid grid = new();
    private readonly PropertyInspector details = new();
    private readonly CommandButton previous = CommandButton.NewerPage();
    private readonly CommandButton next = CommandButton.OlderPage();
    private readonly PageNavigator<(long Time, string Id)> pages = new((long.MaxValue, "\uffff"));
    private List<EndpointRow> rows = [];

    public bool IsLdapSpy { get; }

    public EndpointView(ViewerSettings settings, bool ldapSpy = false) : base(settings)
    {
        IsLdapSpy = ldapSpy;
        grid.Name = ldapSpy ? "LdapSpyGrid" : "EndpointGrid";
        grid.AccessibleName = ldapSpy ? "LDAP Spy Events" : "Endpoint Telemetry Events";
        ConfigureJournalStatus(ldapSpy ? "No LDAP Events Loaded" : "No Endpoint Events Loaded");
        var root = ResultsLayout(2, contentRow: 0);
        root.Controls.Add(PageToolbar(previous, next), 0, 1);
        if (ldapSpy)
            ConfigureJournalGrid(grid, ("Time", "Observed", 155), ("Process", "Process", 160), ("Pid", "PID", 80),
                ("Kind", "Event", 160), ("Result", "Details", 300), ("Peer", "Server", 180));
        else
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
        grid.SetEmptyState(ldapSpy ? "No LDAP Events Loaded" : "No Endpoint Reports Loaded",
            ldapSpy ? "Connect to a local journal to enable LDAP Spy or read events." :
                "Connect to a capture with endpoint telemetry.",
            "Connect…", Connect);
        pages.BindButtons(previous, next, () => rows, row => (row.TimestampUs, row.Id), RequestRefresh);
        grid.CurrentCellChanged += (_, _) => Selection();
        details.Clear(ldapSpy ? "No LDAP event selected." : "No endpoint event selected.");
    }

    protected override string ScopeKey => Settings.PageSize.ToString();
    protected override bool HoldsPage => pages.HasNewer;
    protected override bool PagedByJournal => true;
    protected override void ShowLoading() =>
        Status.Text = IsLdapSpy ? "Loading LDAP events…" : "Loading endpoint events…";

    private void Selection()
    {
        if (grid.CurrentRow is not { Index: >= 0 } selected || selected.Index >= rows.Count)
            return;
        var row = rows[selected.Index];
        details.Show(row.Id, (IsLdapSpy ? row.Process : row.Provider) + " · " + row.Kind, row.Properties);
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
        grid.SetEmptyState(IsLdapSpy ? "Loading LDAP Events…" : "Loading Endpoint Reports…",
            "Reading reported events from the connected database.");
        previous.Enabled = next.Enabled = false;
        details.Clear(IsLdapSpy ? "Loading LDAP events…" : "Loading endpoint telemetry…");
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
        {
            if (IsLdapSpy)
                grid.Rows.Add(JournalTime(row.TimestampUs), row.Process, row.Pid, row.Kind, row.Result, row.Peer);
            else
                grid.Rows.Add(JournalTime(row.TimestampUs), row.Provider, row.Kind, row.Result,
                    row.Pid == "0" ? EvidenceLabels.NotObserved : row.Pid, row.Peer, row.Protocol, row.Cipher,
                    row.CertificateId);
        }
        grid.RestorePosition(position);
        pages.UpdateButtons(previous, next, page.HasMore);
        Status.Text = $"{rows.Count:N0} events · page {pages.PageNumber} · " + (IsLdapSpy ?
            "Windows LDAP client trace" : "Provider reports; correlation shown in connection details");
        grid.SetEmptyState(IsLdapSpy ? "No Matching LDAP Events" : "No Matching Endpoint Reports", IsLdapSpy ?
            "Clear the search or enable LDAP Spy on the toolbar and run an operation in the selected process." :
            "Clear the search filter. If no reports are recorded, inspect capture coverage and telemetry setup.",
            "Clear Search", ClearFilters);
        if (rows.Count == 0)
            details.Clear(IsLdapSpy ? "No matching LDAP events." : "No matching endpoint events.");
        else
            Selection();
    }

    // Keep the current page and its rows so an interrupted journal can recover in place.
    protected override void ShowError(Exception error)
    {
        Status.Text = (IsLdapSpy ? "LDAP events unavailable. " : "Endpoint events unavailable. ") + error.Message;
        grid.SetEmptyState(IsLdapSpy ? "LDAP Events Unavailable" : "Endpoint Reports Unavailable",
            "Check the connection and refresh to retry.",
            "Refresh", RequestRefresh);
    }

    public override void Pause()
    {
        base.Pause();
        Status.Text = "Viewer Updates: paused";
    }
}

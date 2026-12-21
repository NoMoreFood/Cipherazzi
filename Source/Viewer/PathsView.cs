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
    private readonly CommandButton mode = new() { Text = "&Network Graph", AutoSize = true };
    private readonly NetworkCanvas graph = new() { Visible = false };
    private readonly ChoiceBox from = new() { Dock = DockStyle.Fill, AccessibleName = "From Endpoint" };
    private readonly ChoiceBox to = new() { Dock = DockStyle.Fill, AccessibleName = "To Endpoint" };
    private readonly CommandButton swap = new() { Text = "S&wap", AutoSize = true };
    private readonly CommandButton clear = new() { Text = "Clear &Trace", AutoSize = true };
    private readonly CommandButton fit = new() { Text = "Fit &Graph", AutoSize = true };
    private readonly OptionCheckBox either = new() { Text = "E&ither Direction", AutoSize = true };
    private readonly ChoiceBox route = new() { AccessibleName = "Highlighted Paths", Visible = false };
    private readonly FlowLayoutPanel legend = Toolbar();
    private readonly Dictionary<LinkRating, LinkLabel> ratings = [];
    private readonly ChoiceBox services = new() { Dock = DockStyle.Fill, AccessibleName = "Link Evidence" };
    private readonly CommandButton records = new() { Text = "&View Connections", AutoSize = true };
    private readonly TableLayoutPanel endpoints = new() { ColumnCount = 5, Dock = DockStyle.Fill, AutoSize = true };
    private readonly TableLayoutPanel inspector = new() { ColumnCount = 2, Dock = DockStyle.Fill, AutoSize = true };
    private const int TracePageSize = 100;
    private CommunicationNetwork? network;
    private NetworkEndpoint[][] traces = [];
    private CommunicationPath[] observations = [];
    private bool graphMode;
    private bool binding;
    private bool tracing;
    private readonly EmptyState empty = new();
    private readonly TableLayoutPanel details = new() { ColumnCount = 3, AutoSize = true, Dock = DockStyle.Fill };
    private readonly EvidenceCard observation = new("Selected Path", singleLine: true);
    private readonly EvidenceCard algorithms = new("Cipher and Keys", singleLine: true);
    private readonly EvidenceCard outcome = new("Evidence", singleLine: true);
    private readonly Label summary = new() { AutoSize = true, Dock = DockStyle.Fill, UseMnemonic = false };
    private string address = "";
    private int page;
    private NetworkEvidence Evidence => (NetworkEvidence)evidence.SelectedIndex;
    internal bool Reports => Evidence == NetworkEvidence.EndpointReports;
    internal bool Combined => Evidence == NetworkEvidence.All;
    internal event Action? EvidenceChanged;
    internal event Action<PathKey>? RecordsRequested;

    public PathsView(ViewerSettings settings) : base(settings)
    {
        var root = ResultsLayout(7, contentRow: 3);
        var tools = Toolbar();
        evidence.Items.AddRange(["Connections", "Endpoint Reports"]);
        sort.Items.AddRange(["Observations", "Left Endpoint", "Right Endpoint", "Last Seen"]);
        evidence.SelectedIndex = sort.SelectedIndex = 0;
        evidence.AutoFitItems();
        sort.AutoFitItems();
        tools.Controls.Add(Choice("&Evidence", evidence, "Explore captured connections or provider reports. " +
            "In the graph, All Evidence uses the connection filters for both sources and counts records separately."));
        var ordering = Choice("Sort &By", sort,
            "Order all paths by frequency, endpoint address, or the most recent observation.");
        either.Anchor = AnchorStyles.Left;
        tools.Controls.AddRange([mode, ordering, all, open, either, fit, clear]);
        root.Controls.Add(tools, 0, 0);
        endpoints.StretchColumns(1, 4);
        endpoints.Controls.Add(Hints.FieldLabel("&From", from, "Choose a start here or click an endpoint."), 0, 0);
        endpoints.Controls.Add(from, 1, 0);
        endpoints.Controls.Add(swap, 2, 0);
        endpoints.Controls.Add(Hints.FieldLabel("T&o", to, "Choose the destination to trace every path."), 3, 0);
        endpoints.Controls.Add(to, 4, 0);
        root.Controls.Add(endpoints, 0, 1);
        summary.Margin = new Padding(4, 4, 12, 4);
        summary.TextAlign = ContentAlignment.MiddleLeft;
        ConfigureJournalStatus("");
        route.AutoFitItems();
        root.Controls.Add(PageToolbar(previous, next, route, summary), 0, 2);
        var content = new Panel { Dock = DockStyle.Fill, Margin = Padding.Empty };
        content.Controls.Add(diagram);
        content.Controls.Add(graph);
        content.Controls.Add(empty);
        empty.BringToFront();
        root.Controls.Add(content, 0, 3);
        details.StretchColumns(0, 1, 2);
        details.Controls.Add(observation, 0, 0);
        details.Controls.Add(algorithms, 1, 0);
        details.Controls.Add(outcome, 2, 0);
        root.Controls.Add(details, 0, 4);

        // The legend is outside the zoomable surface so counts and keyboard access survive a dense layout.
        foreach (var rating in Enum.GetValues<LinkRating>())
        {
            var item = new LinkLabel
            {
                AutoSize = true, Margin = new Padding(5, 5, 9, 5), LinkBehavior = LinkBehavior.HoverUnderline,
                LinkColor = NetworkCanvas.RatingColor(rating), ActiveLinkColor = NetworkCanvas.RatingColor(rating)
            };
            item.BackColorChanged += (_, _) =>
                item.LinkColor = item.ActiveLinkColor = NetworkCanvas.RatingColor(rating);
            item.LinkClicked += (_, _) => graph.SelectNext(rating);
            var hint = rating switch
            {
                LinkRating.Weak => "Unencrypted traffic, a deprecated group or a cryptographic finding.",
                LinkRating.Classical => "Classical key establishment without a detected weakness.",
                LinkRating.PqKeys => "PQ or hybrid keys. Standardization, completion or PQ server auth is unconfirmed.",
                LinkRating.PqAuthenticated => "Completed exchange with standardized PQ or hybrid keys and PQ server " +
                    "authentication. Certificate trust is separate.",
                _ => "Key evidence is missing, inconclusive or associated with a partial exchange or failure."
            };
            Hints.SetHints((item, hint + " For mixed records, the first matching category from the left wins. " +
                "Click to select the next matching link."));
            ratings.Add(rating, item);
            legend.Controls.Add(item);
        }
        root.Controls.Add(legend, 0, 5);
        inspector.StretchColumns(0);
        inspector.Controls.Add(services, 0, 0);
        inspector.Controls.Add(records, 1, 0);
        root.Controls.Add(inspector, 0, 6);
        Controls.Add(root);
        Hints.SetHints((all, "Show every address within the current filters (Escape in the diagram)."),
            (open, "Open the records for just this path, keeping the active filters (Enter in the diagram)."),
            (mode, "Switch between the path diagram and the network of distinct endpoints."),
            (either, "Include reverse links and reports with an unknown direction. Arrows show recorded roles."),
            (swap, "Reverse the start and destination."), (clear, "Restore the full network (Escape)."),
            (fit, "Fit the displayed network to the window (Home)."),
            (route, "Show the paths together or inspect one sequence of endpoints at a time."));

        // A trace selects endpoints within the full filtered network, independently of the diagram's address.
        void SetMode(bool useGraph)
        {
            graphMode = useGraph;
            if (useGraph)
                evidence.Items.Add("All Evidence");
            else if (evidence.Items.Count > 2)
            {
                binding = true;
                if (Combined)
                    evidence.SelectedIndex = 0;
                evidence.Items.RemoveAt(2);
                binding = false;
            }
            mode.Text = graphMode ? "Path &Diagram" : "&Network Graph";
            endpoints.Visible = either.Visible = fit.Visible = clear.Visible = graph.Visible = graphMode;
            ordering.Visible = diagram.Visible = !graphMode;
        }
        SetMode(false);
        mode.Click += (_, _) =>
        {
            SetMode(!graphMode);
            Reset();
            RequestRefresh();
        };
        from.SelectedIndexChanged += (_, _) => Trace();
        to.SelectedIndexChanged += (_, _) => Trace();
        either.CheckedChanged += (_, _) => Trace();
        swap.Click += (_, _) => SelectEndpoints(to.SelectedIndex, from.SelectedIndex);
        clear.Click += (_, _) => SelectEndpoints(0, 0);
        fit.Click += (_, _) => graph.Fit();
        route.SelectedIndexChanged += (_, _) =>
        {
            if (!binding)
                DrawTrace();
        };
        graph.EndpointClicked += node =>
        {
            var index = from.Items.IndexOf(node);
            if (from.SelectedIndex > 0 && to.SelectedIndex == 0 && index != from.SelectedIndex)
                to.SelectedIndex = index;
            else
                SelectEndpoints(index, 0);
        };
        graph.LinkSelected += Inspect;
        graph.ClearRequested += clear.PerformClick;
        graph.OpenRequested += records.PerformClick;
        services.SelectedIndexChanged += (_, _) =>
        {
            Hints.SetToolTip(services, services.Text);
            if (services.SelectedIndex >= 0)
                records.Text = observations[services.SelectedIndex].Key.Reports ? "&View Reports" : "&View Connections";
        };
        records.Click += (_, _) =>
        {
            if (services.SelectedIndex >= 0)
                RecordsRequested?.Invoke(observations[services.SelectedIndex].Key);
        };

        // Changing evidence switches between the connection and endpoint investigation scopes.
        evidence.SelectedIndexChanged += (_, _) =>
        {
            if (binding)
                return;
            open.Text = records.Text = Reports ? "&View Reports" : "&View Connections";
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

    protected override string ScopeKey => $"{Evidence}|{graphMode}|{Settings.PageSize}|{Settings.Policy}";
    protected override bool HoldsPage => page > 0 || tracing;
    protected override bool PagedByJournal => true;

    public override void Pause()
    {
        CancelDetailLoad();
        tracing = false;
        base.Pause();
    }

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
        if (graphMode)
        {
            Trace(number);
            return;
        }
        page = number;
        ClearResult();
        RequestRefresh();
    }

    protected override Func<DbConnection, CancellationToken, object> PrepareRead(DatabaseSource source, Query query)
    {
        var order = (PathOrder)sort.SelectedIndex;
        var selected = Evidence;
        if (graphMode)
        {
            var policy = Settings.Policy;
            return (connection, token) => CommunicationNetwork.Read(source, query, selected, token, connection, policy);
        }
        var reports = selected == NetworkEvidence.EndpointReports;
        var focus = address;
        var number = page;
        return (connection, token) => PathPage.Read(source, query, reports, focus, order, number, token, connection);
    }

    protected override void ClearResult()
    {
        CancelDetailLoad();
        tracing = false;
        network = null;
        traces = [];
        graph.Clear();
        legend.Visible = false;
        Inspect(null);
        from.Items.Clear();
        to.Items.Clear();
        route.Visible = endpoints.Enabled = fit.Enabled = clear.Enabled = false;
        diagram.ShowPaths(null);
        summary.Text = "";
        previous.Visible = next.Visible = false;
        all.Visible = !graphMode && address.Length > 0;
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
        if (result is CommunicationNetwork dataGraph)
        {
            ShowNetwork(dataGraph);
            return;
        }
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

    private void ShowNetwork(CommunicationNetwork data)
    {
        empty.Visible = data.Links.Count == 0;
        if (data.Links.Count == 0)
        {
            ClearResult();
            empty.Set("No Matching Links", "Choose records with two identifiable endpoints or clear the filters.",
                "Clear Filters", ClearFilters);
            Status.Text = "";
            return;
        }

        // Keep the pair selected as the journal grows, even if the address ordering changes.
        network = data;
        binding = true;
        foreach (var box in new[] { from, to })
        {
            var address = (box.SelectedItem as NetworkEndpoint)?.Address;
            box.BeginUpdate();
            box.Items.Clear();
            box.Items.Add("Choose Endpoint");
            box.Items.AddRange(data.Endpoints);
            box.SelectedIndex = Array.FindIndex(data.Endpoints, node => node.Address == address) + 1;
            box.EndUpdate();
        }
        binding = false;
        endpoints.Enabled = fit.Enabled = true;
        Trace(page, restore: true);
    }

    private void SelectEndpoints(int first, int second)
    {
        binding = true;
        from.SelectedIndex = first;
        to.SelectedIndex = second;
        binding = false;
        Trace();
    }

    private void Trace(int number = 0, bool restore = false)
    {
        if (binding || network is null)
            return;
        CancelDetailLoad();
        tracing = false;
        var start = from.SelectedItem as NetworkEndpoint;
        var end = to.SelectedItem as NetworkEndpoint;
        var index = restore ? route.SelectedIndex : 0;
        var evidence = restore && services.SelectedIndex >= 0 ? observations[services.SelectedIndex].Key : null;
        page = 0;
        traces = [];
        previous.Visible = next.Visible = route.Visible = false;
        swap.Enabled = start != end;
        clear.Enabled = start is not null || end is not null;
        Inspect(null);
        if (start is null || end is null || start == end)
        {
            summary.Text = $"{network.Endpoints.Length:N0} endpoints · {network.Links.Count:N0} links" +
                $" · {network.Observations:N0} records";
            Status.Text = start is not null && start == end ? "Choose two different endpoints." :
                "Click two endpoints to trace. Drag to move or pan. Scroll to zoom.";
            DrawTrace(evidence, restore);
            return;
        }

        // An arbitrary network can contain exponentially many simple paths. Compute only the requested
        // page off the UI thread and look ahead once so the final page never offers a spurious Next.
        tracing = true;
        if (!restore)
        {
            graph.Clear();
            legend.Visible = false;
        }
        summary.Text = "";
        Status.Text = "Tracing paths…";
        var token = RestartDetailLoad();
        var both = either.Checked;
        _ = TrackAsync(LoadAsync());
        async Task LoadAsync()
        {
            try
            {
                var skip = number * TracePageSize;
                var rows = await Task.Run(() => CommunicationNetwork.Trace(start, end, both, token)
                    .Skip(skip).Take(TracePageSize + 1).ToArray(), token);
                if (token.IsCancellationRequested)
                    return;
                if (number > 0 && rows.Length == 0)
                {
                    Trace();
                    return;
                }
                page = number;
                traces = rows.Length > TracePageSize ? rows[..TracePageSize] : rows;
                var more = rows.Length > traces.Length;
                previous.Visible = next.Visible = number > 0 || more;
                previous.Enabled = number > 0;
                next.Enabled = more;
                binding = true;
                route.Items.Clear();
                route.Items.Add(number > 0 || more ? $"Paths {skip + 1:N0}–{skip + traces.Length:N0}" :
                    $"All {traces.Length:N0} Paths");
                static string Length(NetworkEndpoint[] path)
                {
                    var weak = 0;
                    for (var i = 1; i < path.Length; ++i)
                        if (path[i - 1].Links[path[i]].Protection.Rating == LinkRating.Weak)
                            ++weak;
                    var length = path.Length == 2 ? "1 link" : $"{path.Length - 1:N0} links";
                    return weak == 0 ? length : $"{length} · {weak:N0} weak";
                }
                for (var i = 0; i < traces.Length; i++)
                    route.Items.Add($"Path {skip + i + 1:N0} · {Length(traces[i])}");
                route.SelectedIndex = index > 0 && index <= traces.Length ? index : 0;
                route.FitItems();
                route.Visible = traces.Length > 1 || number > 0;
                binding = false;
                summary.Text = traces.Length switch
                {
                    0 => both ? "No Path Found" : "No Directed Path",
                    1 when number == 0 => $"1 path · {Length(traces[0])}",
                    _ => ""
                };
                Status.Text = traces.Length > 0 ? "Links may come from separate sessions. Click a link for evidence." :
                    both ? "These endpoints are disconnected in the current filters." :
                    "Try swapping the endpoints or selecting Either Direction.";
                DrawTrace(evidence, restore);
            }
            catch (OperationCanceledException) { }
            catch (Exception error)
            {
                if (!token.IsCancellationRequested)
                    Status.Text = "Could not trace paths. " + error.Message;
            }
            finally
            {
                if (!token.IsCancellationRequested)
                    binding = tracing = false;
            }
        }
    }

    private void DrawTrace(PathKey? evidence = null, bool restore = false)
    {
        if (network is null)
            return;
        var paths = route.SelectedIndex > 0 && route.SelectedIndex <= traces.Length ?
            [traces[route.SelectedIndex - 1]] : traces;
        graph.ShowNetwork(network, from.SelectedItem as NetworkEndpoint, to.SelectedItem as NetworkEndpoint,
            paths, restore);
        var counts = graph.Links.CountBy(item => item.Protection.Rating).ToDictionary();
        legend.SuspendLayout();
        foreach (var (rating, item) in ratings)
        {
            var count = counts.GetValueOrDefault(rating);
            item.Text = $"● {NetworkCanvas.Caption(rating)} ({count:N0})";
            item.Visible = count > 0;
        }
        legend.Visible = graph.Links.Count > 0;
        legend.ResumeLayout();
        var link = evidence is null ? null :
            graph.Links.FirstOrDefault(item => item.Evidence.Any(path => path.Key == evidence));
        graph.SelectLink(link);
        if (link is not null)
            services.SelectedIndex = Array.FindIndex(observations, path => path.Key == evidence);
    }

    private void Inspect(NetworkLink? link)
    {
        // Keep services separate for exact record drilldown, including both directions of a shared link.
        inspector.Visible = link is not null;
        services.Items.Clear();
        observations = link is null ? [] :
            [.. link.Evidence.OrderBy(row => row.Protection.Rating).ThenByDescending(row => row.Count)];
        if (link is null)
            return;
        services.BeginUpdate();
        foreach (var row in observations)
        {
            var key = row.Key;
            var source = key.SourceAddress.Length == 0 ? key.Computer : key.SourceAddress;
            var destination = key.DestinationAddress.Length == 0 ? key.Peer : key.DestinationAddress;
            var arrow = key.LocalRole switch { "client" => "→", "server" => "←", _ => "—" };
            var port = key.Port > 0 ? $"Port {key.Port}" : "";
            var unit = key.Reports ? "report" : "connection";
            var count = row.Count == 1 ? $"1 {unit}" : $"{row.Count:N0} {unit}s";
            var rating = row.Protection.Rating;
            var rated = row.Protection[rating];
            var classification = NetworkCanvas.Caption(rating) +
                (rated < row.Count ? $" ({rated:N0} of {row.Count:N0})" : "");
            var label = string.Join("  ·  ", new[] { classification, row.Protection.Reason,
                $"{source} {arrow} {destination}", key.Protocol, key.Transport, port, count, key.Peer,
                key.SourceProcess, key.ServerProcess, row.Cipher,
                row.KeyExchange, key.Computer }.Where(value => !string.IsNullOrEmpty(value)));
            services.Items.Add(label.ReplaceLineEndings(" "));
        }
        services.SelectedIndex = 0;
        services.EndUpdate();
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

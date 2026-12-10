using System.Globalization;

namespace Cipherazzi.Viewer;

internal static class ViewCancellation
{
    public static void Release(ref CancellationTokenSource? source)
    {
        source?.Cancel();
        source?.Dispose();
        source = null;
    }

    public static CancellationToken Restart(ref CancellationTokenSource? source, CancellationToken lifetime = default)
    {
        Release(ref source);
        source = lifetime.CanBeCanceled ? CancellationTokenSource.CreateLinkedTokenSource(lifetime) : new();
        return source.Token;
    }
}

internal abstract class InvestigationView : UserControl
{
    protected readonly ViewerSettings Settings;
    protected readonly Label Status = new()
    {
        AutoSize = true,
        Dock = DockStyle.Fill,
        UseMnemonic = false,
        Text = "Connect to a database.",
        Margin = new Padding(3, 4, 3, 3)
    };
    protected DatabaseSource? Source;
    private readonly CancellationTokenSource lifetime = new();
    protected CancellationToken ClosingToken => lifetime.Token;
    private CancellationTokenSource? cancellation;
    private CancellationTokenSource? detailCancellation;
    private readonly HashSet<Task> pending = [];
    private string context = "";
    private DateTime updated;
    private DateTime nextTimedRefresh;
    private (string Identity, long Revision)? stamp;
    private string identity = "";
    private int generation;
    private bool loading;
    public event Action? RefreshRequested;
    public event Action<string>? FilterRequested;
    public event Action? ConnectRequested;
    public event Action? ClearFiltersRequested;

    protected InvestigationView(ViewerSettings settings)
    {
        Settings = settings;
        Dock = DockStyle.Fill;
        Padding = new Padding(3);
    }

    protected static TableLayoutPanel ResultsLayout(int rows, int contentRow)
    {
        var panel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = rows };
        panel.ColumnStyles.Add(new(SizeType.Percent, 100));
        panel.StretchRow(contentRow);
        return panel;
    }

    protected void ConfigureJournalStatus(string text)
    {
        Status.AutoSize = false;
        Status.AutoEllipsis = true;
        Status.TextAlign = ContentAlignment.MiddleLeft;
        Status.Margin = new Padding(3);
        Status.Text = text;
    }

    protected static string JournalTime(long microseconds) => DatabaseSource.FromUnixMicroseconds(microseconds)
        .ToLocalTime().ToString("MM-dd HH:mm:ss.fff", CultureInfo.CurrentCulture);

    protected TableLayoutPanel PageToolbar(params Control[] actions)
    {
        var bar = new TableLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, ColumnCount = actions.Length + 1 };
        bar.StretchColumns(actions.Length);
        for (var column = 0; column < actions.Length; ++column)
            bar.Controls.Add(actions[column], column, 0);
        bar.Controls.Add(Status, actions.Length, 0);
        return bar;
    }

    protected static void ConfigureJournalGrid(ResultGrid grid,
        params (string Name, string Caption, int Width)[] columns)
    {
        ResultGrid.Configure(grid);
        foreach (var (name, caption, width) in columns)
            grid.Columns.Add(Column(name, caption, width, sort: DataGridViewColumnSortMode.NotSortable));
    }

    protected static DataGridViewTextBoxColumn Column(string name, string caption, int width, bool numeric = false,
        DataGridViewColumnSortMode sort = DataGridViewColumnSortMode.Automatic)
    {
        var column = new DataGridViewTextBoxColumn
        {
            Name = name,
            HeaderText = caption,
            Width = width,
            SortMode = sort
        };
        if (numeric)
        {
            column.ValueType = typeof(long);
            column.DefaultCellStyle.Alignment = column.HeaderCell.Style
                .Alignment = DataGridViewContentAlignment.MiddleRight;
            column.DefaultCellStyle.Format = "N0";
        }
        return column;
    }

    protected void RequestRefresh() => RefreshRequested?.Invoke();
    protected void Filter(string value) => FilterRequested?.Invoke(value);
    protected void Connect() => ConnectRequested?.Invoke();
    protected void ClearFilters() => ClearFiltersRequested?.Invoke();
    protected abstract string QueryKey(Query query);
    protected abstract Task<((string Identity, long Revision) Stamp, bool Changed, object? Result)> ReadChangesAsync(
        DatabaseSource source, Query query, (string Identity, long Revision)? known, CancellationToken token);
    protected abstract void ApplyResult(object result);
    protected abstract void ClearResult();
    protected virtual void ApplyStatusResult(object result) { }

    // A paged view keeps its current page until the user moves, and restarts when the journal is replaced.
    protected virtual bool HoldsPage => false;
    protected virtual bool PagedByJournal => false;
    private TimeSpan RefreshInterval => PagedByJournal ? UiTheme.LiveViewPollInterval :
        TimeSpan.FromSeconds(Settings.AnalyticsRefreshSeconds);
    protected virtual DateTime NextTimedRefresh(object result) =>
        PagedByJournal ? DateTime.MaxValue : DateTime.UtcNow.AddMinutes(1);

    protected virtual void ShowLoading() => Status.Text = "Loading…";

    protected virtual void ShowError(Exception error)
    {
        ClearResult();
        Status.Text = "View unavailable. " + error.Message;

        // Replace loading placeholders with a recovery action when an investigation cannot be read.
        var controls = new Stack<Control>();
        controls.Push(this);
        while (controls.TryPop(out var control))
        {
            if (control is ResultGrid grid)
                grid.SetEmptyState("View Unavailable", "Check the database connection and refresh to retry.",
                    "Refresh", RequestRefresh);
            else
                foreach (Control child in control.Controls)
                    controls.Push(child);
        }
    }

    public void SetSource(DatabaseSource source)
    {
        Source = source;
        Reset();
    }

    private void InvalidateLoad()
    {
        ++generation;
        cancellation?.Cancel();
        loading = false;
    }

    public virtual void Reset()
    {
        InvalidateLoad();
        context = "";
        updated = default;
        stamp = null;
        identity = "";
        ClearResult();
        Status.Text = Source is null ? "Connect to a database." : "Loading…";
    }

    public virtual void Pause()
    {
        InvalidateLoad();
        Status.Text = "Viewer Updates: paused.";
    }

    public Task RefreshAsync(DatabaseSource? source, Query query,
        bool force) => TrackAsync(LoadAsync(source, query, force));

    private async Task LoadAsync(DatabaseSource? source, Query query, bool force)
    {
        if (source is null || IsDisposed)
            return;
        var key = string.Join('\0', source.CacheKey, source.Provider, QueryKey(query));
        if (context != key)
        {
            SetSource(source);
            context = key;
        }
        if (!force && (loading || HoldsPage || DateTime.UtcNow - updated < RefreshInterval))
            return;
        var token = ViewCancellation.Restart(ref cancellation);
        var current = ++generation;
        loading = true;
        if (force || stamp is null)
            ShowLoading();
        try
        {
            // Reuse results until observations change or a timed boundary such as a rolling window passes.
            var known = !force && identity.Length > 0 && DateTime.UtcNow < nextTimedRefresh ? stamp : null;
            var (currentStamp, changed, result) = await ReadChangesAsync(source, query, known, token);
            if (current != generation || IsDisposed)
                return;
            if (identity.Length > 0 && identity != currentStamp.Identity)
            {
                // A replacement journal has independent identities, so paging restarts at its newest rows.
                if (PagedByJournal)
                {
                    Reset();
                    context = key;
                    await LoadAsync(source, query, true);
                    return;
                }
                ClearResult();
            }
            identity = currentStamp.Identity;
            if (!changed)
            {
                if (result is not null)
                    ApplyStatusResult(result);
                updated = DateTime.UtcNow;
                return;
            }
            ApplyResult(result!);
            stamp = result is PqcSnapshot snapshot ? (currentStamp.Identity, snapshot.Revision) : currentStamp;
            nextTimedRefresh = NextTimedRefresh(result!);
            updated = DateTime.UtcNow;
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (current == generation && !IsDisposed)
            {
                stamp = null;
                updated = DateTime.UtcNow;
                ShowError(error);
            }
        }
        finally
        {
            if (current == generation)
                loading = false;
        }
    }

    protected void CancelDetailLoad() => detailCancellation?.Cancel();

    protected CancellationToken RestartDetailLoad() => ViewCancellation.Restart(ref detailCancellation, ClosingToken);

    protected async Task TrackAsync(Task task)
    {
        pending.Add(task);
        try { await task; }
        finally { pending.Remove(task); }
    }

    public async Task DrainAsync()
    {
        lifetime.Cancel();
        Pause();
        while (pending.Count > 0)
        {
            try { await Task.WhenAll(pending.ToArray()); }
            catch (Exception) { }
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            ViewCancellation.Release(ref detailCancellation);
            lifetime.Cancel();
            ViewCancellation.Release(ref cancellation);
            lifetime.Dispose();
        }
        base.Dispose(disposing);
    }
}

internal abstract class JournalView(ViewerSettings settings) : InvestigationView(settings)
{
    protected abstract string ScopeKey { get; }
    protected override string QueryKey(Query query) => query.CacheKey + '\0' + ScopeKey;
    protected abstract Func<DbConnection, CancellationToken, object> PrepareRead(DatabaseSource source, Query query);
    protected virtual Func<DbConnection, CancellationToken, object>? PrepareStatusRead(DatabaseSource source,
        Query query) => null;

    protected override Task<((string Identity, long Revision) Stamp, bool Changed, object? Result)> ReadChangesAsync(
        DatabaseSource source, Query query, (string Identity, long Revision)? known, CancellationToken token)
    {
        var read = PrepareRead(source, query);
        var readStatus = PrepareStatusRead(source, query);
        return Task.Run(() => Database.ReadIfChanged(source, known, token, connection => read(connection, token),
            readStatus is null ? null : connection => readStatus(connection, token)), token);
    }

    private static readonly (int Minutes, string Label)[] Windows =
    [
        (15, "Last 15 Minutes"), (60, "Last Hour"), (1440, "Last 24 Hours"), (0, "All Observations")
    ];
    protected static readonly int AllObservationsWindowIndex = Array.FindIndex(Windows, item => item.Minutes == 0);

    protected Func<DbConnection, CancellationToken, object> PreparePqcRead(DatabaseSource source, Query query,
        ComboBox window, string group, bool includeReadiness)
    {
        window.Parent!.Visible = !query.HasDateRange;
        var policies = Settings.SnapshotPolicies();
        var since = Since(WindowMinutes(window));
        return (connection, token) => PqcInsights.Read(source, query, since, long.MaxValue, group, policies, token,
            includeReadiness: includeReadiness, connection: connection);
    }

    protected static DateTime NextWindowExpiry(long firstUs, int minutes) =>
        minutes == 0 || firstUs == long.MaxValue ? DateTime.MaxValue :
            DatabaseSource.FromUnixMicroseconds(firstUs).UtcDateTime.AddMinutes(minutes).AddMilliseconds(1);

    protected static FlowLayoutPanel Toolbar() => new()
    {
        AutoSize = true,
        Dock = DockStyle.Fill,
        WrapContents = true,
        Margin = Padding.Empty
    };

    protected static Control Choice(string label, Control control)
    {
        var group = new TableLayoutPanel { AutoSize = true, ColumnCount = 2, Margin = new Padding(0, 0, 8, 0) };
        group.ColumnStyles.Add(new(SizeType.AutoSize));
        group.ColumnStyles.Add(new(SizeType.AutoSize));
        group.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        control.Anchor = AnchorStyles.Left;
        group.Controls.Add(control, 1, 0);
        return group;
    }

    protected static ChoiceBox KeyChoice(IEnumerable<string> keys)
    {
        // Display title case while retaining the exact query and baseline keys in SelectedItem.
        var choice = new ChoiceBox { AutoSize = true, FormattingEnabled = true };
        choice.Format += (_, e) => e.Value = CultureInfo.InvariantCulture.TextInfo.ToTitleCase((string)e.ListItem!);
        choice.Items.AddRange(keys.ToArray());
        return choice;
    }

    protected ComboBox WindowChoice()
    {
        var window = new ChoiceBox
        {
            AutoSize = true,
            AccessibleName = "Investigation Time Window"
        };
        foreach (var item in Windows)
            window.Items.Add(item.Label);
        window.SelectedIndex = Array.FindIndex(Windows, item => item.Minutes == Settings.AnalyticsMinutes);
        if (window.SelectedIndex < 0)
            window.SelectedIndex = window.Items.Add($"Last {Settings.AnalyticsMinutes:N0} Minutes");
        window.AutoFitItems();
        window.SelectedIndexChanged += (_, _) => { Reset(); RequestRefresh(); };
        return window;
    }

    protected int WindowMinutes(ComboBox window)
    {
        var index = window.SelectedIndex;
        return index < 0 ? 0 : index < Windows.Length ? Windows[index].Minutes : Settings.AnalyticsMinutes;
    }

    protected static long Since(int minutes) => minutes == 0 ? 0 :
        DateTimeOffset.UtcNow.AddMinutes(-minutes).ToUnixTimeMilliseconds() * DatabaseSource.MicrosecondsPerMillisecond;
    protected static DataGridViewCell FirstVisibleCell(DataGridViewRow row) => row.Cells.Cast<DataGridViewCell>()
        .Where(cell => cell.OwningColumn!.Visible).MinBy(cell => cell.OwningColumn!.DisplayIndex)!;

    protected void ConfigureColumns(ResultGrid grid)
    {
        // Persist each investigation grid independently; header menus keep advanced fields available.
        if (Settings.ViewColumns.TryGetValue(grid.Name, out var configured))
        {
            foreach (var setting in configured)
            {
                if (grid.Columns[setting.Name] is not { } column)
                    continue;
                column.Visible = setting.Visible;
                column.Width = setting.Width;
            }
            if (grid.Columns.Cast<DataGridViewColumn>().All(column => !column.Visible))
                grid.Columns[0].Visible = true;
        }
        var menu = new ContextMenuStrip();
        foreach (DataGridViewColumn column in grid.Columns)
        {
            var item = new ToolStripMenuItem(column.HeaderText) { CheckOnClick = true, Checked = column.Visible };
            item.Click += (_, _) =>
            {
                if (!item.Checked && grid.Columns.Cast<DataGridViewColumn>().Count(value => value.Visible) == 1)
                {
                    item.Checked = true;
                    return;
                }
                column.Visible = item.Checked;
                Settings.ViewColumns[grid.Name] = grid.Columns.Cast<DataGridViewColumn>().Select(value =>
                    new ColumnSetting(value.Name, value.Visible,
                        Math.Clamp(value.Width, ViewerSettings.MinimumColumnWidth, ViewerSettings.MaximumColumnWidth)))
                    .ToList();
                try { Settings.Save(Settings.PersistencePath); }
                catch (Exception error) when (
                    error is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException)
                { Status.Text = "Column settings could not be saved. " + error.Message; }
            };
            menu.Items.Add(item);
        }
        grid.ColumnHeaderMouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Right)
                menu.Show(Cursor.Position);
        };
        grid.Disposed += (_, _) => menu.Dispose();
    }
}

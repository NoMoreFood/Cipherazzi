using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace Cipherazzi.Viewer;

// Decoded HTTP and HTTPS requests and responses from the HTTP Spy store beside the connected journal.
internal sealed class HttpSpyView : InvestigationView
{
    private readonly ResultGrid grid = new() { Name = "HttpSpyGrid", AccessibleName = "Decoded HTTP messages" };
    private readonly TextBox request = Pane("Request message");
    private readonly TextBox response = Pane("Response message");
    private readonly CommandButton previous = new() { Text = "&Newer", AutoSize = true, Enabled = false };
    private readonly CommandButton next = new() { Text = "Ol&der", AutoSize = true, Enabled = false };
    private readonly ChoiceBox payload = new()
    {
        DropDownStyle = ComboBoxStyle.DropDownList,
        AutoSize = true,
        AccessibleName = "Payload view"
    };
    private readonly CommandButton previewRequest = BodyButton("Preview image", "Preview the request image");
    private readonly CommandButton saveRequest = BodyButton("Save body…", "Save the request body to a file");
    private readonly CommandButton previewResponse = BodyButton("Preview image", "Preview the response image");
    private readonly CommandButton saveResponse = BodyButton("Save body…", "Save the response body to a file");
    private readonly ToolStripMenuItem copyUrl = new("Copy &URL") { Enabled = false };
    private readonly ToolStripMenuItem copyCurl = new("Copy as c&URL (PowerShell)") { Enabled = false };
    private readonly ToolStripMenuItem connection = new("View &TLS connection") { Enabled = false, Visible = false };
    private readonly Label metadata = new()
    {
        Dock = DockStyle.Fill, AutoEllipsis = true, UseMnemonic = false,
        TextAlign = ContentAlignment.MiddleLeft, AccessibleName = "Message connection and timings",
        Margin = new Padding(2, 0, 2, 2)
    };
    private readonly ToolTip hints = new();
    private readonly FlowLayoutPanel findBar = new()
    {
        AutoSize = true, Dock = DockStyle.Fill, Visible = false, WrapContents = false
    };
    private readonly InputTextBox find = new() { AccessibleName = "Find in message", Width = 220 };
    private TextBox? findTarget;
    private readonly PageNavigator<PageCursor> pages = new(PageCursor.Newest);
    private List<HttpExchangeRow> rows = [];
    private sealed record MessageBodies(HttpMessageText.DecodedBody Request, HttpMessageText.DecodedBody Response,
        HttpBodyFile? RequestFile, HttpBodyFile? ResponseFile)
    {
        public static MessageBodies Prepare(HttpExchangeDetail detail)
        {
            var row = detail.Row;
            var request = HttpMessageText.Prepare(detail.RequestHeaders, detail.RequestBody);
            var response = HttpMessageText.Prepare(detail.ResponseHeaders, detail.ResponseBody);
            return new(request, response, row.State == "encrypted" ? null :
                HttpMessageText.BodyFile(detail.RequestHeaders, request, row.RequestBytes, row.Target),
                row.State == "encrypted" || row.Status is null ? null :
                HttpMessageText.BodyFile(detail.ResponseHeaders, response, row.ResponseBytes, row.Target));
        }
    }

    private MessageBodies? bodies;
    private HttpExchangeDetail? detail;
    private HttpBodyFile? requestFile, responseFile;
    private string summaryText = "", notice = "";
    internal HttpBodyFile? ResponseFile => responseFile;
    private CancellationTokenSource? detailCancellation;
    public event Action<HttpExchangeRow>? ConnectionRequested;

    public HttpSpyView(ViewerSettings settings) : base(settings)
    {
        Status.AutoSize = false;
        Status.AutoEllipsis = true;
        Status.TextAlign = ContentAlignment.MiddleLeft;
        Status.Margin = new Padding(3);
        Status.Text = "No HTTP Spy messages loaded";
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        root.RowStyles.Add(new(SizeType.Percent, 100));
        root.RowStyles.Add(new(SizeType.AutoSize));
        root.RowStyles.Add(new(SizeType.AutoSize));
        root.ColumnStyles.Add(new(SizeType.Percent, 100));
        var toolbar = new TableLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, ColumnCount = 5 };
        for (var column = 0; column < 4; ++column)
            toolbar.ColumnStyles.Add(new(SizeType.AutoSize));
        toolbar.ColumnStyles.Add(new(SizeType.Percent, 100));
        payload.Items.AddRange(["Automatic", "Raw text", "Hex", "Base64 decoded", "URL decoded", "SAML", "JWT"]);
        payload.SelectedIndex = 0;
        payload.Anchor = AnchorStyles.Left;
        payload.FontChanged += (_, _) => FitPayload();
        payload.DpiChangedAfterParent += (_, _) => FitPayload();
        FitPayload();
        toolbar.Controls.Add(previous, 0, 0);
        toolbar.Controls.Add(next, 1, 0);
        toolbar.Controls.Add(new Label
        {
            Text = "&Payload",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(12, 0, 3, 0)
        }, 2, 0);
        toolbar.Controls.Add(payload, 3, 0);
        toolbar.Controls.Add(Status, 4, 0);
        root.Controls.Add(toolbar, 0, 2);
        var findNext = new CommandButton { Text = "Find next", AutoSize = true };
        var closeFind = new CommandButton { Text = "Close", AutoSize = true };
        findBar.Controls.AddRange([new Label { Text = "Find", AutoSize = true, Anchor = AnchorStyles.Left },
            find, findNext, closeFind]);
        root.Controls.Add(findBar, 0, 1);
        findNext.Click += (_, _) => FindNext();
        closeFind.Click += (_, _) => { findBar.Visible = false; findTarget?.Focus(); };
        find.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                FindNext();
            }
        };
        ResultGrid.Configure(grid);
        foreach (var (name, caption, width) in new[]
        {
            ("Time", "Started", 125), ("Process", "Process", 130), ("Method", "Method", 70), ("Status", "Status", 60),
            ("Host", "Host", 170), ("Path", "Path", 260), ("Type", "Content type", 120), ("Size", "Response", 80),
            ("Duration", "Time (ms)", 80), ("Protocol", "Protocol", 130), ("State", "State", 85)
        })
            grid.Columns.Add(Column(name, caption, width, sort: DataGridViewColumnSortMode.NotSortable));
        foreach (var name in new[] { "Status", "Size", "Duration" })
            grid.Columns[name]!.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;

        // The path takes the width the other columns leave, so long targets stay readable on wide windows.
        grid.Columns["Path"]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
        grid.Columns["Path"]!.MinimumWidth = 200;
        var menu = new ContextMenuStrip();
        menu.Items.AddRange([copyUrl, copyCurl, connection]);
        grid.ContextMenuStrip = menu;
        copyUrl.Click += (_, _) =>
        {
            if (detail is not null)
                Clipboard.SetText(detail.Row.Url);
        };
        copyCurl.Click += (_, _) =>
        {
            if (detail is not null)
            {
                Clipboard.SetText(Curl(detail));
                notice = Redacted(detail) ? "Copied with missing credentials: capture again with Keep cookies and " +
                    "credentials to replay authentication." : "Copied as cURL.";
                if (detail.Row.RequestBytes > detail.RequestBody.LongLength)
                    notice += " The request body is incomplete.";
                UpdateStatus();
            }
        };
        connection.Click += (_, _) =>
        {
            if (detail is not null)
                ConnectionRequested?.Invoke(detail.Row);
        };

        // Requests sit beside their responses beneath the message list.
        var messages = UiLayout.Split(Orientation.Vertical, new(1200, 300), 600, firstMinimum: 120);
        messages.Margin = Padding.Empty;
        messages.Panel1.Controls.Add(Titled("Request", request, previewRequest, saveRequest));
        messages.Panel2.Controls.Add(Titled("Response", response, previewResponse, saveResponse));
        var split = UiLayout.Split(Orientation.Horizontal, new(1200, 600), 340);
        split.Panel1.Controls.Add(grid);
        var details = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        details.ColumnStyles.Add(new(SizeType.Percent, 100));
        details.RowStyles.Add(new(SizeType.AutoSize));
        details.RowStyles.Add(new(SizeType.Percent, 100));
        metadata.Height = Font.Height + 4;
        metadata.FontChanged += (_, _) => metadata.Height = metadata.Font.Height + 4;
        details.Controls.Add(metadata, 0, 0);
        details.Controls.Add(messages, 0, 1);
        split.Panel2.Controls.Add(details);
        void FitMessages()
        {
            // Hidden panes can collapse while inherited fonts and DPI are being laid out.
            var height = split.ClientSize.Height - split.SplitterWidth;
            if (height <= 0)
                return;
            var rowHeight = grid.Rows.Count > 0 ? grid.Rows[0].Height : grid.RowTemplate.Height;
            var first = Math.Min(height, grid.ColumnHeadersHeight + rowHeight * 3 + grid.Margin.Vertical +
                (SystemInformation.HorizontalScrollBarHeight + 4) * grid.DeviceDpi / UiTheme.DefaultDpi);
            var last = Math.Min(height - first, metadata.Height + Math.Max(request.Font.Height, response.Font.Height) *
                6 + saveResponse.GetPreferredSize(Size.Empty).Height);
            split.Panel1MinSize = split.Panel2MinSize = 0;
            split.SplitterDistance = Math.Clamp(split.SplitterDistance, first, height - last);
            split.Panel1MinSize = first;
            split.Panel2MinSize = last;
        }
        split.Resize += (_, _) => FitMessages();
        metadata.FontChanged += (_, _) => FitMessages();
        saveResponse.FontChanged += (_, _) => FitMessages();
        grid.RowHeightChanged += (_, _) => FitMessages();
        grid.ColumnHeadersHeightChanged += (_, _) => FitMessages();
        root.Controls.Add(split, 0, 0);
        Controls.Add(root);
        grid.SetEmptyState("No HTTP Spy messages", "Connect to a capture journal recorded with HTTP Spy.",
            "Connect…", Connect);
        pages.BindButtons(previous, next, () => rows, row => new(row.StartedUs, row.Id), RequestRefresh);
        grid.CurrentCellChanged += (_, _) => _ = TrackAsync(SelectionAsync());
        previewRequest.Click += (_, _) => Preview(requestFile);
        previewResponse.Click += (_, _) => Preview(responseFile);
        saveRequest.Click += async (_, _) => await ChooseAndSaveAsync(requestFile);
        saveResponse.Click += async (_, _) => await ChooseAndSaveAsync(responseFile);
        payload.SelectedIndexChanged += async (_, _) =>
        {
            if (detail is null)
                return;
            var loaded = detail;
            detailCancellation?.Cancel();
            detailCancellation?.Dispose();
            detailCancellation = CancellationTokenSource.CreateLinkedTokenSource(ClosingToken);
            var token = detailCancellation.Token;
            try { await TrackAsync(PresentAsync(loaded, token)); }
            catch (OperationCanceledException) { }
            catch (Exception error)
            {
                if (!token.IsCancellationRequested && !IsDisposed)
                    Clear("Message unavailable. " + error.Message);
            }
        };
        Clear("Select a message to read its request and response.");
    }

    // The drop-down is at least as wide as its longest view name plus the arrow, at the current font and scaling.
    private void FitPayload() => payload.MinimumSize = new(payload.Items.Cast<string>()
        .Max(item => TextRenderer.MeasureText(item, payload.Font).Width) +
        16 * payload.DeviceDpi / UiTheme.DefaultDpi +
        SystemInformation.GetVerticalScrollBarWidthForDpi(payload.DeviceDpi), 0);

    private static TextBox Pane(string name) => new()
    {
        Multiline = true,
        ReadOnly = true,
        WordWrap = false,
        ScrollBars = ScrollBars.Both,
        Dock = DockStyle.Fill,
        Font = new Font("Consolas", UiTheme.BaseFontSize),
        AccessibleName = name,
        MaxLength = 0
    };

    private static CommandButton BodyButton(string text, string name) => new()
    {
        Text = text,
        AutoSize = true,
        Visible = false,
        AccessibleName = name,
        Margin = new Padding(6, 0, 0, 2)
    };

    private static Control Titled(string title, Control content, params CommandButton[] actions)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2,
            Margin = Padding.Empty
        };
        panel.RowStyles.Add(new(SizeType.AutoSize));
        panel.RowStyles.Add(new(SizeType.Percent, 100));
        panel.ColumnStyles.Add(new(SizeType.Percent, 100));
        var header = new TableLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            ColumnCount = actions.Length + 1,
            Margin = Padding.Empty
        };
        header.ColumnStyles.Add(new(SizeType.Percent, 100));
        header.Controls.Add(new Label
        {
            Text = title,
            AutoSize = true,
            UseMnemonic = false,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(2)
        }, 0, 0);
        for (var index = 0; index < actions.Length; ++index)
        {
            header.ColumnStyles.Add(new(SizeType.AutoSize));
            header.Controls.Add(actions[index], index + 1, 0);
        }
        panel.Controls.Add(header, 0, 0);
        panel.Controls.Add(content, 0, 1);
        return panel;
    }

    private void UpdateStatus() => Status.Text = summaryText + (notice.Length > 0 ? " · " + notice : "");

    // Offer to preview a picture or save a binary body only when the selected message has one.
    private void ShowBodyActions(HttpBodyFile? requested, HttpBodyFile? received)
    {
        requestFile = requested;
        responseFile = received;
        previewRequest.Visible = requested is { Image: true };
        saveRequest.Visible = requested is not null;
        previewResponse.Visible = received is { Image: true };
        saveResponse.Visible = received is not null;
        notice = "";
    }

    // Bound the display bitmap independently of the original body retained for saving.
    internal static Bitmap? DecodeImage(byte[] bytes, out Size size)
    {
        const long MaximumImagePixels = 100_000_000;
        const int MaximumPreviewSide = 4096;
        size = Size.Empty;
        try
        {
            using var stream = new MemoryStream(bytes);
            using var decoded = Image.FromStream(stream, false, false);
            size = decoded.Size;
            if ((long)size.Width * size.Height > MaximumImagePixels)
                return null;
            var scale = Math.Min(1.0, (double)MaximumPreviewSide / Math.Max(size.Width, size.Height));
            return new Bitmap(decoded, Math.Max(1, (int)(size.Width * scale)), Math.Max(1, (int)(size.Height * scale)));
        }
        catch (Exception error) when (error is ArgumentException or OutOfMemoryException or ExternalException)
        {
            return null;
        }
    }

    private void Preview(HttpBodyFile? file)
    {
        if (file is null)
            return;
        using var image = DecodeImage(file.Bytes, out var original);
        if (image is not null)
        {
            try
            {
                notice = "";
                UpdateStatus();
                var caption = $"{file.FileName} · {original.Width:N0} × {original.Height:N0} pixels · " +
                    FormatSize(file.Bytes.Length) + (file.Partial ? " · Partial" : "");
                using var dialog = new ImagePreviewDialog(image, caption, Font);
                UiTheme.Apply(dialog);
                dialog.ShowDialog(this);
                return;
            }
            catch (Exception error) when (error is ArgumentException or OutOfMemoryException or ExternalException) { }
        }
        notice = "This image cannot be previewed; save it to open it elsewhere.";
        UpdateStatus();
    }

    private async Task ChooseAndSaveAsync(HttpBodyFile? file)
    {
        if (file is null)
            return;
        using var dialog = new SaveFileDialog { Title = "Save body", FileName = file.FileName, Filter = "All files|*.*" };
        if (dialog.ShowDialog(this) == DialogResult.OK)
            await SaveBodyAsync(file, dialog.FileName);
    }

    internal async Task<bool> SaveBodyAsync(HttpBodyFile file, string path)
    {
        try
        {
            await ExportFile.WriteAsync(path, (stream, token) => stream.WriteAsync(file.Bytes, token).AsTask(),
                CancellationToken.None, Source);
            notice = $"Saved {FormatSize(file.Bytes.Length)} to {Path.GetFileName(path)}" +
                (file.Partial ? "; the collector kept only part of this body." : ".");
            UpdateStatus();
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
        {
            notice = "The body could not be saved. " + error.Message;
            UpdateStatus();
            return false;
        }
    }

    private void Clear(string message)
    {
        detail = null;
        bodies = null;
        metadata.Text = "";
        hints.SetToolTip(metadata, "");
        request.WordWrap = true;
        request.Text = message;
        response.Text = "";
        copyUrl.Enabled = copyCurl.Enabled = connection.Enabled = false;
        connection.Visible = false;
        ShowBodyActions(null, null);
    }

    private static string FormatSize(long bytes)
    {
        const long BytesPerKilobyte = 1024;
        const long BytesPerMegabyte = BytesPerKilobyte * BytesPerKilobyte;
        return bytes switch
        {
            < BytesPerKilobyte => bytes.ToString("N0", CultureInfo.CurrentCulture) + " B",
            < BytesPerMegabyte => (bytes / (double)BytesPerKilobyte).ToString("N1", CultureInfo.CurrentCulture) + " KB",
            _ => (bytes / (double)BytesPerMegabyte).ToString("N1", CultureInfo.CurrentCulture) + " MB"
        };
    }

    private static bool RedactedHeader(string line, int colon) =>
        colon > 0 && line.AsSpan(colon + 1).TrimStart().StartsWith("[redacted", StringComparison.Ordinal);

    private static bool Redacted(HttpExchangeDetail value) => value.RequestHeaders.Split("\r\n")
        .Any(line => RedactedHeader(line, line.IndexOf(':')));

    internal static string Curl(HttpExchangeDetail value)
    {
        // Preserve recorded arguments as PowerShell literals, including every accepted apostrophe delimiter.
        string Quote(string text) => "'" + text.Replace("'", "''")
            .Replace("\u2018", "\u2018\u2018").Replace("\u2019", "\u2019\u2019")
            .Replace("\u201a", "\u201a\u201a").Replace("\u201b", "\u201b\u201b") + "'";
        var command = new StringBuilder("curl.exe -i -X ").Append(Quote(value.Row.Method)).Append(' ')
            .Append(Quote(value.Row.Url));
        foreach (var line in value.RequestHeaders.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0 || RedactedHeader(line, colon) ||
                line[..colon].Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                line[..colon].Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                continue;
            command.Append(" -H ").Append(Quote(line));
        }
        // A temporary body file preserves binary bytes and avoids the native command-line length limit.
        var script = command.ToString();
        if (value.RequestBody.Length > 0)
            script = "& {\r\n    $ErrorActionPreference = 'Stop'\r\n" +
                "    $cipherazziBody = [IO.Path]::GetTempFileName()\r\n    try {\r\n" +
                "        [IO.File]::WriteAllBytes($cipherazziBody, [Convert]::FromBase64String('" +
                Convert.ToBase64String(value.RequestBody) + "'))\r\n        " + command +
                " --data-binary ('@' + $cipherazziBody)\r\n    } finally {\r\n" +
                "        [IO.File]::Delete($cipherazziBody)\r\n    }\r\n}";
        return (Redacted(value) ? "# WARNING: Redacted credential headers were omitted; authentication may fail.\r\n" :
            "") + (value.Row.RequestBytes > value.RequestBody.LongLength ?
            "# WARNING: The captured request body is incomplete; replay will omit missing bytes.\r\n" : "") + script;
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == (Keys.Control | Keys.F) && (request.Focused || response.Focused || findBar.ContainsFocus))
        {
            findTarget = response.Focused ? response : request.Focused ? request : findTarget ?? request;
            if (findTarget.SelectionLength > 0)
                find.Text = findTarget.SelectedText;
            findBar.Visible = true;
            find.Focus();
            find.SelectAll();
            return true;
        }
        if (keyData == Keys.F3 && (request.Focused || response.Focused || findBar.ContainsFocus))
        {
            if (request.Focused || response.Focused)
                findTarget = response.Focused ? response : request;
            FindNext();
            return true;
        }
        if (keyData == Keys.Escape && findBar.Visible)
        {
            findBar.Visible = false;
            findTarget?.Focus();
            return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    private void FindNext()
    {
        var pane = findTarget ?? request;
        if (find.Text.Length == 0)
            return;
        var start = Math.Min(pane.TextLength, pane.SelectionStart + pane.SelectionLength);
        var position = pane.Text.IndexOf(find.Text, start, StringComparison.OrdinalIgnoreCase);
        if (position < 0)
            position = pane.Text.IndexOf(find.Text, StringComparison.OrdinalIgnoreCase);
        notice = position < 0 ? "Text not found in this message." : "";
        if (position >= 0)
        {
            pane.Select(position, find.Text.Length);
            pane.ScrollToCaret();
            pane.Focus();
        }
        UpdateStatus();
    }

    private async Task SelectionAsync()
    {
        detailCancellation?.Cancel();
        if (grid.CurrentRow is not { Index: >= 0 } selected || selected.Index >= rows.Count || Source is null)
            return;
        var row = rows[selected.Index];
        Clear("Reading message…");
        detailCancellation?.Dispose();
        detailCancellation = CancellationTokenSource.CreateLinkedTokenSource(ClosingToken);
        var token = detailCancellation.Token;
        var selectedSource = Source;
        try
        {
            await PresentAsync(await Task.Run(() => HttpSpyStore.ReadDetail(selectedSource, row.Id, token), token),
                token);
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (!token.IsCancellationRequested && !IsDisposed)
                Clear(error.Message);
        }
    }

    private async Task PresentAsync(HttpExchangeDetail loaded, CancellationToken token)
    {
        var view = (HttpPayloadView)Math.Max(0, payload.SelectedIndex);
        var row = loaded.Row;
        var cached = ReferenceEquals(detail, loaded) ? bodies : null;
        var (decoded, texts) = await Task.Run(() =>
        {
            var prepared = cached ?? MessageBodies.Prepare(loaded);
            token.ThrowIfCancellationRequested();
            return (prepared, Describe(loaded, view, prepared));
        }, token);
        if (token.IsCancellationRequested || IsDisposed)
            return;
        detail = loaded;
        bodies = decoded;
        metadata.Text = $"Client: {row.Client}" + (row.Process.Length > 0 ? $" ({row.Process})" : "") +
            $" → Server: {row.Server} · " +
            $"Flow #{row.FlowId} (Seq {row.Sequence}) · Send: {row.SendMs:N1} ms | " +
            $"Wait (TTFB): {row.WaitMs:N1} ms | Receive: {row.ReceiveMs:N1} ms";
        hints.SetToolTip(metadata, metadata.Text + (row.ClientPath.Length > 0 ? "\r\n" + row.ClientPath : "") +
            (row.Account.Length > 0 ? "\r\nAccount: " + row.Account : ""));
        ShowBodyActions(decoded.RequestFile, decoded.ResponseFile);
        if (summaryText.Length > 0)
            UpdateStatus();
        request.WordWrap = false;
        request.Text = texts.Request;
        response.Text = texts.Response;
        copyUrl.Enabled = copyCurl.Enabled = loaded.Row.State != "encrypted";
        connection.Enabled = row.Scheme == "https";
        connection.Visible = connection.Enabled;
    }

    private static (string Request, string Response) Describe(HttpExchangeDetail value, HttpPayloadView view,
        MessageBodies bodies)
    {
        var row = value.Row;
        if (row.State == "encrypted")
            return ($"This {row.Transport} connection to {(row.Host.Length > 0 ? row.Host : row.Server)} was not " +
                $"decoded.\r\n\r\n{value.Row.Note}\r\n\r\nClient {row.Client}\r\nServer {row.Server}", "");
        var requestText = HttpMessageText.Render($"{row.Method} {row.Target} {row.Version}",
            value.RequestHeaders, bodies.Request, row.RequestBytes, view);
        var responseText = row.Status is null ? "(no response was observed)" : HttpMessageText.Render(
            $"{row.Version} {row.Status} {value.Reason}".TrimEnd(), value.ResponseHeaders, bodies.Response,
            row.ResponseBytes, view);
        var note = row.Note.Length > 0 ? $"\r\n\r\n[{row.Note}]" : "";
        return (requestText, responseText + note);
    }

    protected override string QueryKey(Query query) => query.Search;
    protected override TimeSpan RefreshInterval => UiTheme.LiveViewPollInterval;
    protected override bool HoldsPage => pages.Page > 0;
    protected override bool PagedByJournal => true;
    protected override DateTime NextTimedRefresh(object result) => DateTime.MaxValue;
    protected override void ShowLoading() => Status.Text = "Reading HTTP Spy messages…";

    public override void Reset()
    {
        pages.Reset();
        base.Reset();
    }

    protected override void ClearResult()
    {
        detailCancellation?.Cancel();
        summaryText = "";
        rows.Clear();
        grid.Rows.Clear();
        grid.SetEmptyState("Reading HTTP Spy messages…", "Reading decoded messages from the connected journal.");
        previous.Enabled = next.Enabled = false;
        Clear("Reading HTTP Spy messages…");
    }

    protected override async Task<((string Identity, long Revision) Stamp, bool Changed, object? Result)>
        ReadChangesAsync(DatabaseSource source, Query query, (string Identity, long Revision)? known,
            CancellationToken token)
    {
        var cursor = pages.Cursor;
        var snapshot = await Task.Run(() => HttpSpyStore.Read(source, query.Search, cursor, Database.PageSize, known,
            token), token).ConfigureAwait(false);
        return snapshot is null ? (known!.Value, false, null) : (snapshot.Stamp, true, snapshot);
    }

    protected override void ApplyResult(object result)
    {
        var snapshot = (HttpSpySnapshot)result;
        var position = grid.FindPosition(rows, snapshot.Rows, row => row.Id);
        rows = snapshot.Rows;
        grid.Rows.Clear();
        foreach (var row in rows)
            grid.Rows.Add(DateTimeOffset.FromUnixTimeMilliseconds(
                    row.StartedUs / DatabaseSource.MicrosecondsPerMillisecond).ToLocalTime()
                .ToString("MM-dd HH:mm:ss.fff", CultureInfo.CurrentCulture), row.Process,
                row.State == "encrypted" ? "TLS" : row.Method,
                row.Status?.ToString(CultureInfo.CurrentCulture) ?? "",
                row.Host.Length > 0 ? row.Host : row.Server,
                row.State == "encrypted" ? "Not decoded: " + row.Note : row.Target, row.ContentType,
                row.Status is null ? "" : FormatSize(row.ResponseBytes),
                row.State is "pending" or "encrypted" ? "" :
                    row.DurationMs.ToString("N1", CultureInfo.CurrentCulture),
                row.Version.Length > 0 ? row.Version + " · " + row.Transport : row.Transport,
                row.State switch
                {
                    "complete" => "Complete",
                    "pending" => "No response",
                    "partial" => "Partial",
                    "encrypted" => "Encrypted",
                    _ => row.State
                });
        if (position.Selected >= 0)
            grid.CurrentCell = grid.Rows[position.Selected].Cells[0];
        if (position.FirstVisible >= 0)
            grid.FirstDisplayedScrollingRowIndex = position.FirstVisible;
        previous.Enabled = pages.Page > 0;
        next.Enabled = snapshot.HasMore;
        var summary = snapshot.Summary;
        summaryText = $"{rows.Count:N0} messages · page {pages.Page + 1}" + (summary is null ? "" :
            $" · Decoded {summary.Decoded:N0} of {summary.TlsConnections:N0} HTTPS connections" +
            (summary.WithoutSecrets > 0 ? $" · {summary.WithoutSecrets:N0} without logged secrets" : "") +
            (summary.Unsupported + summary.Failed > 0 ?
                $" · {summary.Unsupported + summary.Failed:N0} not decodable" : "") +
            " · Contains decrypted traffic");
        UpdateStatus();
        grid.SetEmptyState("No matching HTTP Spy messages",
            "Clear the search filter. The collector records messages while it runs with --httpspy.",
            "Clear search", ClearFilters);
        if (rows.Count == 0)
            Clear("No matching HTTP Spy messages.");
        else
            _ = TrackAsync(SelectionAsync());
    }

    protected override void ShowError(Exception error)
    {
        ClearResult();

        // Keep the list's explanation short; the message pane carries the details.
        var denied = error is HttpSpyUnavailableException { Denied: true };
        var absent = error is HttpSpyUnavailableException { Denied: false };
        Status.Text = denied ? "HTTP Spy messages need administrator rights." :
            absent ? "No HTTP Spy messages for this journal." : "HTTP Spy messages are unavailable.";
        Clear(error.Message);
        if (absent)
            grid.SetEmptyState("No HTTP Spy messages", "This journal has no decoded HTTP or HTTPS traffic.");
        else
            grid.SetEmptyState(denied ? "Administrator rights are needed" : "HTTP Spy messages are unavailable",
                denied ? "Start the viewer as an administrator to read decrypted traffic." :
                    "Refresh to try again.", "Refresh", RequestRefresh);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            hints.Dispose();
            detailCancellation?.Cancel();
            detailCancellation?.Dispose();
            detailCancellation = null;
        }
        base.Dispose(disposing);
    }
}

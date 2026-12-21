using System.Drawing.Drawing2D;

namespace Cipherazzi.Viewer;

internal sealed class PathDiagram : Control
{
    private sealed record Node(string Computer, string Address, string Title, string Detail);
    private sealed record Hit(Rectangle Bounds, int Row, string Address, string Hint);
    private readonly List<Hit> hits = [];
    private readonly List<(GraphicsPath Curve, int Row)> links = [];
    private readonly ToolTip hint = new() { AutoPopDelay = UiTheme.ToolTipAutoPopDelayMs };
    private readonly VScrollBar scroll = new() { Dock = DockStyle.Right, Visible = false };
    private PathPage? data;
    private int selected;
    private int visible = 1;
    private int Gap => Math.Max(4, LogicalToDeviceUnits(4));
    private int Header => Font.Height + 2 * Gap;
    private int RowHeight => Font.Height * 2 + 3 * Gap;
    internal CommunicationPath? Selected => data?.Rows.ElementAtOrDefault(selected);
    internal event Action? SelectionChanged;
    internal event Action<string>? AddressRequested;
    internal event Action? OpenRequested;

    public PathDiagram()
    {
        Dock = DockStyle.Fill;
        DoubleBuffered = ResizeRedraw = TabStop = true;
        AccessibleName = "Communication Paths";
        AccessibleRole = AccessibleRole.Chart;
        Controls.Add(scroll);
        scroll.ValueChanged += (_, _) => Invalidate();
        SizeChanged += (_, _) => UpdateScroll();
        FontChanged += (_, _) => UpdateScroll();
        DpiChangedAfterParent += (_, _) => UpdateScroll();
        GotFocus += (_, _) => Invalidate();
        LostFocus += (_, _) => Invalidate();
        MouseLeave += (_, _) => hint.SetToolTip(this, null);
    }

    internal void ShowPaths(PathPage? page)
    {
        // Retain the selected path and its position when live counts change the sort order.
        var key = Selected?.Key;
        var offset = selected - scroll.Value;
        data = page;
        selected = Math.Max(0, page?.Rows.FindIndex(row => row.Key == key) ?? 0);
        ClearHits();
        UpdateScroll();
        ScrollTo(key is null ? 0 : selected - offset);
        SelectionChanged?.Invoke();
        Invalidate();
    }

    private void UpdateScroll()
    {
        visible = Math.Max(1, (Height - Header - Gap) / RowHeight);
        var count = data?.Rows.Count ?? 0;
        scroll.Visible = count > visible;
        scroll.Maximum = Math.Max(0, count - 1);
        scroll.LargeChange = visible;
        ScrollTo(scroll.Value);
        Invalidate();
    }

    private void ScrollTo(int first) =>
        scroll.Value = Math.Clamp(first, 0, Math.Max(0, (data?.Rows.Count ?? 0) - visible));

    private void SelectRow(int index)
    {
        if (data is not { Rows.Count: > 0 })
            return;
        selected = Math.Clamp(index, 0, data.Rows.Count - 1);
        ScrollTo(Math.Clamp(scroll.Value, selected - visible + 1, selected));
        SelectionChanged?.Invoke();
        Invalidate();
    }

    protected override bool IsInputKey(Keys keyData) => (keyData & Keys.KeyCode) is
        Keys.Up or Keys.Down or Keys.Left or Keys.Right or Keys.Home or Keys.End or Keys.PageDown or Keys.PageUp ||
        base.IsInputKey(keyData);

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (Selected is not { } path)
            return;
        switch (e.KeyCode)
        {
            case Keys.Up: SelectRow(selected - 1); break;
            case Keys.Down: SelectRow(selected + 1); break;
            case Keys.Home: SelectRow(0); break;
            case Keys.End: SelectRow(data!.Rows.Count - 1); break;
            case Keys.PageUp: SelectRow(selected - visible); break;
            case Keys.PageDown: SelectRow(selected + visible); break;
            case Keys.Left when path.Key.SourceAddress.Length > 0:
                AddressRequested?.Invoke(path.Key.SourceAddress);
                break;
            case Keys.Right when path.Key.DestinationAddress.Length > 0:
                AddressRequested?.Invoke(path.Key.DestinationAddress);
                break;
            case Keys.Escape: AddressRequested?.Invoke(""); break;
            case Keys.Enter: OpenRequested?.Invoke(); break;
            default: return;
        }
        e.Handled = e.SuppressKeyPress = true;
    }

    protected override void OnMouseWheel(MouseEventArgs e)
    {
        var lines = SystemInformation.MouseWheelScrollLines;
        ScrollTo(scroll.Value - Math.Sign(e.Delta) * (lines < 0 ? visible : lines));
        base.OnMouseWheel(e);
    }

    private Hit? HitTest(Point point)
    {
        if (hits.FirstOrDefault(hit => hit.Bounds.Contains(point)) is { } hit)
            return hit;
        using var pen = new Pen(Color.Black, Gap * 2);
        for (var index = links.Count - 1; index >= 0; --index)
        {
            var (curve, row) = links[index];
            if (curve.IsOutlineVisible(point, pen))
                return hits.First(item => item.Row == row);
        }
        return null;
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        var hit = HitTest(e.Location);
        var text = hit?.Hint ?? "";
        if (text != hint.GetToolTip(this))
            hint.SetToolTip(this, text);
        Cursor = hit is { Row: >= 0 } or { Address.Length: > 0 } ? Cursors.Hand : Cursors.Default;
    }

    protected override void OnMouseClick(MouseEventArgs e)
    {
        base.OnMouseClick(e);
        if (e.Button != MouseButtons.Left || HitTest(e.Location) is not { } hit)
            return;
        Focus();
        if (hit.Row >= 0)
            SelectRow(hit.Row);
        else if (hit.Address.Length > 0)
            AddressRequested?.Invoke(hit.Address);
    }

    protected override void OnMouseDoubleClick(MouseEventArgs e)
    {
        base.OnMouseDoubleClick(e);
        if (e.Button == MouseButtons.Left && HitTest(e.Location) is { Row: >= 0 } hit)
        {
            SelectRow(hit.Row);
            OpenRequested?.Invoke();
        }
    }

    private static Node Endpoint(PathKey key, bool left)
    {
        if (left)
        {
            var identity = key.Reports && key.SourceAddress.Length == 0 ? key.Computer : key.SourceAddress;
            var name = key.SourceProcess.Length > 0 ? key.SourceProcess : EvidenceLabels.Format(identity);
            var detail = key.SourceProcess.Length > 0 ? EvidenceLabels.Format(identity) : "Process Unknown";
            return new(key.Computer, key.SourceAddress, name, detail);
        }
        var address = key.DestinationAddress;
        var named = key.Peer.Length > 0 && key.Peer != address;
        var title = named ? key.Peer : address;
        var subtitle = key.Port > 0 ? $"Port {key.Port}" : "Port Unknown";
        if (named && address.Length > 0)
        {
            subtitle = address.Contains(':') && key.Port > 0 ? $"[{address}]" : address;
            if (key.Port > 0)
                subtitle += ":" + key.Port;
        }
        if (key.ServerProcess.Length > 0)
            subtitle += " · " + key.ServerProcess;
        return new(key.Computer, address, EvidenceLabels.Format(title), subtitle);
    }

    private static Color LinkColor(CommunicationPath path) => SystemInformation.HighContrast ? SystemColors.WindowText :
        path.Alerts > 0 || path.Unencrypted > 0 ? UiTheme.Error :
        path.Partial > 0 ? UiTheme.Dark ? Color.FromArgb(255, 194, 95) : Color.FromArgb(158, 92, 5) : UiTheme.Accent;

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        ClearHits();
        var graphics = e.Graphics;
        graphics.Clear(UiTheme.Surface);
        var width = ClientSize.Width - (scroll.Visible ? scroll.Width : 0);
        if (data is not { Rows.Count: > 0 } || width < Gap * 20 || Height < Header + RowHeight)
            return;

        // Only lay out the viewport. Each path has a separate center label even where both endpoints coincide.
        var first = scroll.Value;
        var rows = Enumerable.Range(first, Math.Min(visible, data.Rows.Count - first)).ToArray();
        var reports = data.Rows[0].Key.Reports;
        var gap = Gap;
        var pitch = Math.Min((Height - Header - gap) / rows.Length, RowHeight * 2);
        var top = Header + (Height - Header - pitch * rows.Length) / 2;
        var nodeWidth = width / 4;
        var middle = width * 28 / 100;
        var center = (width - middle) / 2;
        var boxHeight = RowHeight - gap;
        int Y(int row) => top + (row - first) * pitch + pitch / 2;
        graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var bold = new Font(Font, FontStyle.Bold);
        using var border = new Pen(UiTheme.Border);
        const TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
            TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
        void TextAt(string value, Rectangle area, Color color, bool strong = false, bool right = false) =>
            TextRenderer.DrawText(graphics, value, strong ? bold : Font, area, color,
                flags | (right ? TextFormatFlags.Right : TextFormatFlags.Left));
        TextAt(reports ? "Local Endpoint" : "Client", new(gap * 3, 0, nodeWidth, Header), UiTheme.Muted, true);
        TextAt("Connection", new(center + 2 * gap, 0, middle * 2 / 3, Header), UiTheme.Muted, true);
        TextAt("Count", new(center + middle * 2 / 3, 0, middle / 3 - 2 * gap, Header), UiTheme.Muted, true, true);
        TextAt(reports ? "Remote Peer" : "Server", new(width - nodeWidth + gap, 0, nodeWidth - gap, Header),
            UiTheme.Muted, true);
        graphics.DrawLine(border, 0, Header, width, Header);

        // Place shared endpoints near the center of their links, leaving one full label per distinct node.
        var nodes = new List<(Node Node, Rectangle Bounds, bool Active)>();
        var anchors = new Dictionary<(int Row, bool Left), Point>();
        foreach (var left in new[] { true, false })
        {
            var groups = rows.GroupBy(row => Endpoint(data.Rows[row].Key, left))
                .OrderBy(group => group.Average(Y)).ToArray();
            var minimum = Header + RowHeight / 2;
            for (var i = 0; i < groups.Length; ++i)
            {
                var group = groups[i];
                var maximum = Height - RowHeight / 2 - (groups.Length - i - 1) * RowHeight;
                var y = Math.Clamp((int)group.Average(Y), minimum, maximum);
                minimum = y + RowHeight;
                var rect = new Rectangle(left ? gap : width - nodeWidth - gap, y - boxHeight / 2,
                    nodeWidth, boxHeight);
                nodes.Add((group.Key, rect, group.Contains(selected)));
                foreach (var row in group)
                    anchors[(row, left)] = new Point(left ? rect.Right : rect.Left, y);
            }
        }

        // Paint the selected route last. An arrow requires an observed role at the local endpoint.
        foreach (var row in rows.OrderBy(row => row == selected))
        {
            var path = data.Rows[row];
            var color = LinkColor(path);
            var active = row == selected;
            var weight = (float)Math.Sqrt((double)path.Count / data.Largest);
            using var line = new Pen(Color.FromArgb(active || SystemInformation.HighContrast ? 255 : 125, color),
                gap * (0.35f + weight + (active ? 0.25f : 0)));
            using var ink = new SolidBrush(line.Color);
            foreach (var left in new[] { true, false })
            {
                var end = anchors[(row, left)];
                var start = new Point(left ? center : center + middle, Y(row));
                var bend = (end.X - start.X) / 2;
                var arrow = path.Key.LocalRole == (left ? "server" : "client");
                var tip = arrow ? end.X + (left ? 2 : -2) * gap : end.X;
                var curve = new GraphicsPath();
                curve.AddBezier(start, new Point(start.X + bend, start.Y), new Point(end.X - bend, end.Y),
                    new Point(tip, end.Y));
                links.Add((curve, row));
                graphics.DrawPath(line, curve);
                if (arrow)
                    graphics.FillPolygon(ink, [end, new Point(tip, end.Y - gap), new Point(tip, end.Y + gap)]);
            }
        }

        void Box(Rectangle bounds, string title, string detail, bool active, Color color, string count = "")
        {
            var foreground = active && SystemInformation.HighContrast ? SystemColors.HighlightText : UiTheme.Foreground;
            var secondary = active ? foreground : UiTheme.Muted;
            using var fill = new SolidBrush(active ? UiTheme.Selection : UiTheme.Canvas);
            using var outline = new Pen(active ? UiTheme.Accent : UiTheme.Border, active ? 2 : 1);
            graphics.FillRectangle(fill, bounds);
            graphics.DrawRectangle(outline, bounds);
            if (count.Length > 0)
            {
                using var stripe = new SolidBrush(color);
                graphics.FillRectangle(stripe, bounds.Left, bounds.Top, gap, bounds.Height);
            }
            bounds.Inflate(-2 * gap, 0);
            if (count.Length > 0)
            {
                TextAt(count, bounds, foreground, true, true);
                bounds.Width -= TextRenderer.MeasureText(count, bold).Width + gap;
            }
            bounds.Y += (bounds.Height - 2 * Font.Height) / 2;
            bounds.Height = Font.Height;
            TextAt(title, bounds, foreground, true);
            bounds.Y += Font.Height;
            TextAt(detail, bounds, secondary);
        }
        foreach (var (node, bounds, active) in nodes)
        {
            Box(bounds, node.Title, node.Detail, active, UiTheme.Border);
            var tip = $"{node.Title}\n{node.Detail}\nCollector  {node.Computer}";
            if (node.Address.Length > 0)
                tip += "\nClick to follow this address in either direction.";
            hits.Add(new(bounds, -1, node.Address, tip));
        }
        foreach (var row in rows)
        {
            var path = data.Rows[row];
            var key = path.Key;
            var bounds = new Rectangle(center, Y(row) - boxHeight / 2, middle, boxHeight);
            var title = EvidenceLabels.Format(key.Protocol) + (key.Transport.Length > 0 ? " · " + key.Transport : "");
            var detail = path.Alerts > 0 ? $"{path.Alerts:N0} " + (reports ? "Failed" : "With Alerts") :
                path.Unencrypted > 0 ? $"{path.Unencrypted:N0} Unencrypted" :
                path.Partial > 0 ? $"{path.Partial:N0} Partial" :
                path.KeyExchange is null ? "Multiple Key Exchanges" :
                path.KeyExchange.Length > 0 ? path.KeyExchange :
                path.Cipher is null ? "Multiple Ciphers" : EvidenceLabels.Format(path.Cipher);
            Box(bounds, title, detail, selected == row, LinkColor(path), path.Count.ToString("N0"));
            hits.Add(new(bounds, row, "", $"{title} · {path.Count:N0}\n{detail}\nDouble-click to open records."));
            if (Focused && selected == row)
                ControlPaint.DrawFocusRectangle(graphics, Rectangle.Inflate(bounds, -2, -2));
        }
    }

    private void ClearHits()
    {
        hits.Clear();
        foreach (var (curve, _) in links)
            curve.Dispose();
        links.Clear();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            ClearHits();
            hint.Dispose();
        }
        base.Dispose(disposing);
    }
}

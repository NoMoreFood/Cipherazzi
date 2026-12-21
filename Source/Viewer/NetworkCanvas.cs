using System.Drawing.Drawing2D;

namespace Cipherazzi.Viewer;

internal sealed class NetworkCanvas : Control
{
    private const float CardWidth = 206, CardHeight = 62, Column = 365, Row = 122;
    private readonly Dictionary<NetworkEndpoint, PointF> positions = [];
    private readonly ToolTip hint = new() { AutoPopDelay = UiTheme.ToolTipAutoPopDelayMs };
    private readonly List<(NetworkLink Link, RectangleF Label)> labels = [];
    private NetworkEndpoint? start;
    private NetworkEndpoint? end;
    private NetworkLink? selected;
    private object? hover;
    private object? pressed;
    private Point down;
    private PointF origin;
    private bool moving;
    private bool fitted = true;
    private float scale = 1;
    private PointF offset;
    private long largest;
    private float top;
    internal List<NetworkLink> Links { get; private set; } = [];
    internal event Action<NetworkEndpoint>? EndpointClicked;
    internal event Action<NetworkLink?>? LinkSelected;
    internal event Action? ClearRequested;
    internal event Action? OpenRequested;

    public NetworkCanvas()
    {
        Dock = DockStyle.Fill;
        TabStop = ResizeRedraw = DoubleBuffered = true;
        AccessibleName = "Communication Network";
        AccessibleRole = AccessibleRole.Chart;
        SizeChanged += (_, _) => { if (fitted) Fit(); };
        FontChanged += (_, _) => Fit();
        GotFocus += (_, _) => Invalidate();
        LostFocus += (_, _) => Invalidate();
        MouseLeave += (_, _) => Hover(null);
    }

    internal void Clear()
    {
        positions.Clear();
        Links = [];
        selected = null;
        start = end = null;
        labels.Clear();
        Hover(null);
        Invalidate();
    }

    internal void ShowNetwork(CommunicationNetwork network, NetworkEndpoint? first, NetworkEndpoint? last,
        NetworkEndpoint[][] paths, bool restore)
    {
        start = first;
        end = last;
        labels.Clear();
        Hover(null);
        if (paths.Length == 0 && first is not null && last is not null && first != last)
        {
            positions.Clear();
            positions[first] = PointF.Empty;
            positions[last] = new(Column, 0);
            Links = [];
            fitted = true;
        }
        else if (paths.Length == 0)
        {
            // Selecting just the start keeps the rest of the network under the pointer.
            var same = Links == network.Links;
            Links = network.Links;
            if (!same && !KeepPositions(network.Endpoints, restore))
                ArrangeNetwork(network.Endpoints);
        }
        else
        {
            // Only include links that actually occur on a selected path, never all edges between its nodes.
            var ranks = new Dictionary<NetworkEndpoint, (double Total, int Count)>();
            var edges = new HashSet<NetworkLink>();
            var depth = (int)Math.Ceiling(paths.Average(path => path.Length - 1));
            foreach (var path in paths)
            {
                for (var i = 0; i < path.Length; i++)
                {
                    var (total, count) = ranks.GetValueOrDefault(path[i]);
                    ranks[path[i]] = (total + (double)i * depth / (path.Length - 1), count + 1);
                    if (i > 0)
                        edges.Add(path[i - 1].Links[path[i]]);
                }
            }
            Links = [.. edges];
            if (!KeepPositions(ranks.Keys, restore))
                Arrange(ranks.ToDictionary(pair => pair.Key, pair => pair.Key == first ? 0 : pair.Key == last ? depth :
                    Math.Clamp((int)Math.Round(pair.Value.Total / pair.Value.Count), 1, depth - 1)));
        }
        largest = Links.Count == 0 ? 0 : Links.Max(link => link.Count);
        AccessibleDescription = $"{positions.Count:N0} endpoints and {Links.Count:N0} links. " +
            "Use the endpoint lists to trace paths or arrow keys to inspect links.";
        if (fitted)
            Fit();
        Invalidate();
    }

    private bool KeepPositions(ICollection<NetworkEndpoint> nodes, bool restore)
    {
        // A live revision replaces endpoint objects. Reuse dragged positions if the same set is still visible.
        var saved = restore && positions.Count == nodes.Count ?
            positions.ToDictionary(pair => pair.Key.Address, pair => pair.Value) : null;
        positions.Clear();
        if (saved is null || !nodes.All(node => saved.ContainsKey(node.Address)))
            return false;
        foreach (var node in nodes)
            positions[node] = saved[node.Address];
        return true;
    }

    private void ArrangeNetwork(NetworkEndpoint[] nodes)
    {
        // Place senders first, then peers whose incoming links are accounted for. Start residual cycles at
        // a well-connected endpoint and keep neighbours together where direction wasn't recorded.
        var levels = new Dictionary<NetworkEndpoint, int>();
        var incoming = nodes.ToDictionary(node => node, node => node.Links.Count(pair => pair.Value.Allows(pair.Key)));
        var queue = new Queue<NetworkEndpoint>();
        foreach (var root in nodes.OrderBy(node => incoming[node] > 0).ThenByDescending(node => node.Links.Count))
        {
            if (!levels.TryAdd(root, 0))
                continue;
            queue.Enqueue(root);
            while (queue.TryDequeue(out var node))
            {
                foreach (var peer in node.Links.Keys.OrderBy(item => item.Address, StringComparer.OrdinalIgnoreCase))
                {
                    var link = node.Links[peer];
                    if (levels.ContainsKey(peer) || (link.Allows(node) ? --incoming[peer] > 0 : link.Allows(peer)))
                        continue;
                    levels[peer] = levels[node] + 1;
                    queue.Enqueue(peer);
                }
            }
        }
        Arrange(levels);
    }

    private void Arrange(Dictionary<NetworkEndpoint, int> levels)
    {
        // Fold long chains into rows and large fans into columns so Fit remains usable on sparse networks.
        var columns = levels.GroupBy(pair => pair.Value).OrderBy(group => group.Key).ToArray();
        var rows = Math.Max(5, (int)Math.Ceiling(Math.Sqrt(levels.Count * 1.7)));
        var wrap = Math.Max(5, (int)Math.Ceiling(Math.Sqrt(columns.Length)));
        float topEdge = 0;
        var rightToLeft = false;
        foreach (var band in columns.Chunk(wrap))
        {
            var height = Math.Min(rows, band.Max(column => column.Count()));
            var left = rightToLeft ? wrap - 1 : 0;
            var step = rightToLeft ? -1 : 1;
            foreach (var column in band)
            {
                var length = Math.Min(column.Count(), rows);
                var index = 0;
                foreach (var (node, _) in column)
                {
                    var x = (left + step * (index / rows)) * Column;
                    positions.Add(node, new(x, topEdge + (index % rows + (height - length) / 2f) * Row));
                    ++index;
                }
                left += step * ((column.Count() - 1) / rows + 1);
            }
            topEdge += (height + 0.5f) * Row;
            rightToLeft = !rightToLeft;
        }
        fitted = true;
    }

    private PointF ScreenPoint(PointF point) => new(offset.X + point.X * scale, offset.Y + point.Y * scale);
    private PointF WorldPoint(Point point) => new((point.X - offset.X) / scale, (point.Y - offset.Y) / scale);

    internal void Fit()
    {
        if (positions.Count == 0 || Width < 2 || Height < 2)
            return;
        var left = positions.Values.Min(point => point.X) - CardWidth / 2 - 20;
        var right = positions.Values.Max(point => point.X) + CardWidth / 2 + 20;
        top = positions.Values.Min(point => point.Y);
        var bottom = positions.Values.Max(point => point.Y) + CardHeight / 2 + 20;
        var above = top - CardHeight / 2 - 20;
        if (Links.Any(link => IsLong(positions[link.First], positions[link.Second])))
            above -= 105;
        if (Links.Any(link => positions[link.First].X == positions[link.Second].X))
            right += 110;
        scale = Math.Min(Font.Height / 17f, Math.Min(Width / (right - left), Height / (bottom - above)));
        offset = new((Width - (left + right) * scale) / 2, (Height - (above + bottom) * scale) / 2);
        fitted = true;
        Invalidate();
    }

    private void Zoom(Point point, float factor)
    {
        var anchor = WorldPoint(point);
        scale = Math.Clamp(scale * factor, 0.002f, Font.Height / 6f);
        offset = new(point.X - anchor.X * scale, point.Y - anchor.Y * scale);
        fitted = false;
        Invalidate();
    }

    private static bool IsLong(PointF a, PointF b) => Math.Abs(a.X - b.X) > Column * 1.4f;

    // End curves on the card boundary so each recorded direction has a visible arrowhead.
    private (PointF A, PointF B, PointF C, PointF D) Curve(NetworkLink link)
    {
        var a = positions[link.First];
        var d = positions[link.Second];
        PointF b, c;
        if (link.First == link.Second)
        {
            a.X += CardWidth / 2;
            d.X = a.X;
            a.Y -= 14;
            d.Y += 14;
            b = new(a.X + 90, a.Y - 35);
            c = new(d.X + 90, d.Y + 35);
        }
        else if (IsLong(a, d))
        {
            a.Y -= CardHeight / 2;
            d.Y -= CardHeight / 2;
            var bend = top - 180 - (a.Y + d.Y - top * 2) / 6;
            b = new(a.X, bend);
            c = new(d.X, bend);
        }
        else if (Math.Abs(a.X - d.X) < CardWidth + 35)
        {
            a.X += CardWidth / 2;
            d.X += CardWidth / 2;
            var bend = Math.Max(a.X, d.X) + 92;
            b = new(bend, a.Y);
            c = new(bend, d.Y);
        }
        else
        {
            var side = Math.Sign(d.X - a.X) * CardWidth / 2;
            a.X += side;
            d.X -= side;
            b = new((a.X + d.X) / 2, a.Y);
            c = new(b.X, d.Y);
        }
        return (ScreenPoint(a), ScreenPoint(b), ScreenPoint(c), ScreenPoint(d));
    }

    private object? Hit(Point point)
    {
        var world = WorldPoint(point);
        foreach (var (node, center) in positions)
            if (Math.Abs(center.X - world.X) <= CardWidth / 2 && Math.Abs(center.Y - world.Y) <= CardHeight / 2)
                return node;
        foreach (var (link, label) in labels)
            if (label.Contains(point))
                return link;
        using var stroke = new Pen(Color.Black, Math.Max(10, scale * 11));
        using var curve = new GraphicsPath();
        foreach (var link in Links)
        {
            var (a, b, c, d) = Curve(link);
            if (point.X < Math.Min(a.X, d.X) - 10 || point.X > Math.Max(b.X, Math.Max(a.X, d.X)) + 10 ||
                point.Y < Math.Min(b.Y, Math.Min(a.Y, d.Y)) - 10 || point.Y > Math.Max(a.Y, d.Y) + 30)
                continue;
            curve.Reset();
            curve.AddBezier(a, b, c, d);
            if (curve.IsOutlineVisible(point, stroke))
                return link;
        }
        return null;
    }

    private void Hover(object? item)
    {
        if (item == hover)
            return;
        hover = item;
        Cursor = item is null ? Cursors.Default : Cursors.Hand;
        var text = item switch
        {
            NetworkEndpoint node => $"{node}\n{node.Links.Count:N0} links · Click to trace or drag to move.",
            NetworkLink link => Describe(link),
            _ => ""
        };
        hint.SetToolTip(this, text);
        Invalidate();
    }

    private static string Arrow(NetworkLink link) =>
        link.Forward ? link.Reverse ? "↔" : "→" : link.Reverse ? "←" : "—";

    internal static string Caption(LinkRating rating) => rating switch
    {
        LinkRating.Weak => "Weak",
        LinkRating.Classical => "Classical",
        LinkRating.PqKeys => "PQ / Hybrid",
        LinkRating.PqAuthenticated => "PQ Keys + PQ Auth",
        _ => "Unknown"
    };

    internal static Color RatingColor(LinkRating rating) => SystemInformation.HighContrast ?
        SystemColors.WindowText : rating switch
        {
            LinkRating.Weak => UiTheme.Dark ? Color.FromArgb(255, 133, 130) : Color.FromArgb(191, 42, 53),
            LinkRating.Classical => UiTheme.Dark ? Color.FromArgb(255, 194, 95) : Color.FromArgb(155, 89, 0),
            LinkRating.PqKeys => UiTheme.Accent,
            LinkRating.PqAuthenticated => UiTheme.Dark ? Color.FromArgb(87, 218, 157) : Color.FromArgb(0, 124, 76),
            _ => UiTheme.Muted
        };

    private static string Describe(NetworkLink link)
    {
        var protection = link.Protection;
        var counts = Enum.GetValues<LinkRating>().Where(rating => protection[rating] > 0)
            .Select(rating => $"{Caption(rating)} ({protection[rating]:N0})");
        var service = link.Service.Length > 0 ? link.Service + " · " : "";
        var flags = link.Alerts > 0 ? $" · {link.Alerts:N0} alerts or failures" : "";
        if (link.Unencrypted > 0)
            flags += $" · {link.Unencrypted:N0} unencrypted";
        if (link.Partial > 0)
            flags += $" · {link.Partial:N0} partial";
        return $"{link.First}  {Arrow(link)}  {link.Second}\n{service}{link.Count:N0} records{flags}\n" +
            string.Join(" · ", counts) + $"\n{protection.Reason}\nClick to inspect the evidence.";
    }

    internal void SelectNext(LinkRating rating)
    {
        // Cycle through matching links in the displayed trace, including ones outside the panned viewport.
        var start = selected is null ? 0 : Links.IndexOf(selected) + 1;
        var index = Links.FindIndex(start, link => link.Protection.Rating == rating);
        if (index < 0)
            index = Links.FindIndex(link => link.Protection.Rating == rating);
        if (index < 0)
            return;
        var link = Links[index];
        SelectLink(link);
        if (!ClientRectangle.Contains(Point.Round(ScreenPoint(positions[link.First]))) ||
            !ClientRectangle.Contains(Point.Round(ScreenPoint(positions[link.Second]))))
            Fit();
    }

    internal void SelectLink(NetworkLink? link)
    {
        selected = link;
        LinkSelected?.Invoke(link);
        Invalidate();
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button != MouseButtons.Left)
            return;
        Focus();
        pressed = Hit(e.Location);
        down = e.Location;
        origin = pressed is NetworkEndpoint node ? positions[node] : offset;
        Capture = true;
        moving = false;
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        if (!Capture || e.Button != MouseButtons.Left)
        {
            Hover(Hit(e.Location));
            return;
        }
        var dx = e.X - down.X;
        var dy = e.Y - down.Y;
        if (!moving && Math.Abs(dx) + Math.Abs(dy) < LogicalToDeviceUnits(4))
            return;
        moving = true;
        fitted = false;
        Hover(null);
        Cursor = Cursors.SizeAll;
        if (pressed is NetworkEndpoint node && positions.ContainsKey(node))
            positions[node] = new(origin.X + dx / scale, origin.Y + dy / scale);
        else
            offset = new(origin.X + dx, origin.Y + dy);
        Invalidate();
    }

    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        if (e.Button != MouseButtons.Left)
            return;
        Capture = false;
        Cursor = Cursors.Default;
        if (!moving && pressed == Hit(e.Location))
        {
            if (pressed is NetworkEndpoint node)
                EndpointClicked?.Invoke(node);
            else
                SelectLink(pressed as NetworkLink);
        }
        pressed = null;
    }

    protected override void OnMouseWheel(MouseEventArgs e)
    {
        Zoom(e.Location, MathF.Pow(1.18f, e.Delta / 120f));
        base.OnMouseWheel(e);
    }

    protected override bool IsInputKey(Keys keyData) => (keyData & Keys.KeyCode) is
        Keys.Up or Keys.Down or Keys.Left or Keys.Right or Keys.Home || base.IsInputKey(keyData);

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        var center = new Point(Width / 2, Height / 2);
        switch (e.KeyCode)
        {
            case Keys.Home: Fit(); break;
            case Keys.Add or Keys.Oemplus: Zoom(center, 1.25f); break;
            case Keys.Subtract or Keys.OemMinus: Zoom(center, 0.8f); break;
            case Keys.Escape: ClearRequested?.Invoke(); break;
            case Keys.Enter when selected is not null: OpenRequested?.Invoke(); break;
            case Keys.Up or Keys.Down or Keys.Left or Keys.Right when Links.Count > 0:
                var next = e.KeyCode is Keys.Down or Keys.Right;
                var index = selected is null ? next ? -1 : Links.Count : Links.IndexOf(selected);
                SelectLink(Links[Math.Clamp(index + (next ? 1 : -1), 0, Links.Count - 1)]);
                break;
            default: return;
        }
        e.Handled = e.SuppressKeyPress = true;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var g = e.Graphics;
        g.Clear(UiTheme.Surface);
        labels.Clear();
        if (positions.Count == 0)
            return;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var highContrast = SystemInformation.HighContrast;
        var accent = highContrast ? SystemColors.WindowText : UiTheme.Accent;
        var destination = highContrast ? accent : UiTheme.Dark ? Color.FromArgb(73, 211, 184) :
            Color.FromArgb(0, 120, 105);
        var textScale = Math.Max(0.65f, scale);
        using var title = new Font(Font.FontFamily, 15 * textScale, FontStyle.Bold, GraphicsUnit.Pixel);
        using var detail = new Font(Font.FontFamily, 14 * textScale, GraphicsUnit.Pixel);
        using var background = new SolidBrush(UiTheme.Surface);
        using var border = new Pen(UiTheme.Border);
        const TextFormatFlags flags = TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding |
            TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis;

        // Use a light grid as a point of reference while panning and moving endpoints.
        if (!highContrast)
        {
            using var dot = new SolidBrush(Color.FromArgb(130, UiTheme.Border));
            var step = Math.Max(18, 24 * scale);
            for (var x = offset.X % step; x < Width; x += step)
                for (var y = offset.Y % step; y < Height; y += step)
                    g.FillRectangle(dot, x, y, 1.5f, 1.5f);
        }

        RectangleF Card(PointF center) => new(center.X - CardWidth * scale / 2, center.Y - CardHeight * scale / 2,
            CardWidth * scale, CardHeight * scale);
        var nodes = positions.Select(pair => (Node: pair.Key, Bounds: Card(ScreenPoint(pair.Value))))
            .Where(item => item.Bounds.IntersectsWith(ClientRectangle)).ToArray();
        var badges = new List<(string Text, Color Color)>();
        void DrawLink(NetworkLink link)
        {
            var (a, b, c, d) = Curve(link);
            if (Math.Max(Math.Max(a.X, d.X), b.X) < 0 || Math.Min(a.X, d.X) > Width ||
                Math.Min(Math.Min(a.Y, d.Y), b.Y) > Height || Math.Max(a.Y, d.Y) + 35 * scale < 0)
                return;
            var active = link == selected || link == hover || hover == link.First || hover == link.Second;
            var rating = link.Protection.Rating;
            var color = RatingColor(rating);
            var weight = MathF.Sqrt((float)link.Count / largest);
            var width = Math.Max(rating == LinkRating.Weak ? 2 : 1, scale * (1.6f + weight * 3));
            var opacity = active || highContrast ? 255 : selected is not null ? 105 :
                rating == LinkRating.Weak ? 255 : 206;
            using var pen = new Pen(Color.FromArgb(opacity, color), width + (active ? 2 : 0));
            if (!link.Forward && !link.Reverse)
                pen.DashStyle = DashStyle.Dash;
            g.DrawBezier(pen, a, b, c, d);
            if (scale < 0.18f)
                return;
            using var ink = new SolidBrush(color);
            void Arrowhead(PointF tip, PointF control)
            {
                var size = Math.Max(4, 11 * scale);
                var angle = MathF.Atan2(control.Y - tip.Y, control.X - tip.X);
                var x = size * MathF.Cos(angle);
                var y = size * MathF.Sin(angle);
                g.FillPolygon(ink, [tip, new PointF(tip.X + x - y / 2, tip.Y + y + x / 2),
                    new PointF(tip.X + x + y / 2, tip.Y + y - x / 2)]);
            }
            if (link.Forward)
                Arrowhead(d, c);
            if (link.Reverse)
                Arrowhead(a, b);

            // A link badge belongs at the midpoint of its curve, clear of cards and neighbouring badges.
            if (scale < 0.6f)
                return;
            var value = rating == LinkRating.Weak ? $"{link.Protection[rating]:N0} weak" :
                link.Alerts > 0 ? $"{link.Alerts:N0} " + (link.Evidence[0].Key.Reports ? "failed" : "alerts") :
                link.Partial > 0 ? $"{link.Partial:N0} partial" :
                highContrast ? Caption(rating) :
                link.Service.Length is > 0 and <= 15 ? link.Service : $"{link.Count:N0} records";
            var size = TextRenderer.MeasureText(g, value, detail, new Size(int.MaxValue, int.MaxValue),
                TextFormatFlags.SingleLine | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            var x = (a.X + 3 * b.X + 3 * c.X + d.X) / 8;
            var y = (a.Y + 3 * b.Y + 3 * c.Y + d.Y) / 8;
            var area = new RectangleF(x - size.Width / 2f - 6, y - size.Height / 2f - 3, size.Width + 12,
                size.Height + 6);
            var padded = RectangleF.Inflate(area, 4, 4);
            if (!ClientRectangle.Contains(Rectangle.Ceiling(area)) ||
                labels.Any(item => item.Label.IntersectsWith(padded)) ||
                nodes.Any(item => item.Bounds.IntersectsWith(padded)))
                return;
            labels.Add((link, area));
            badges.Add((value, color));
        }
        // Keep a single weak observation visible even when more frequent services cross the same curve.
        foreach (var link in Links)
            if (link != selected && link.Protection.Rating != LinkRating.Weak)
                DrawLink(link);
        foreach (var link in Links)
            if (link != selected && link.Protection.Rating == LinkRating.Weak)
                DrawLink(link);
        if (selected is not null)
            DrawLink(selected);
        for (var i = 0; i < labels.Count; i++)
        {
            var (link, area) = labels[i];
            var (text, color) = badges[i];
            var radius = new SizeF(area.Height / 2, area.Height / 2);
            g.FillRoundedRectangle(background, area, radius);
            using var outline = new Pen(link == selected || link == hover ? color : UiTheme.Border);
            g.DrawRoundedRectangle(outline, area, radius);
            TextRenderer.DrawText(g, text, detail, Rectangle.Round(area), color,
                flags | TextFormatFlags.HorizontalCenter);
        }

        // Keep every endpoint visible at overview scale, adding labels as the user zooms in.
        foreach (var (node, bounds) in nodes)
        {
            var marked = node == start || node == end;
            var active = node == hover || node == selected?.First || node == selected?.Second;
            var color = node == end ? destination : accent;
            using var ink = new SolidBrush(color);
            if (scale < 0.33f)
            {
                var radius = Math.Max(marked ? 5 : 2, scale * 22);
                g.FillEllipse(ink, bounds.Left + bounds.Width / 2 - radius, bounds.Top + bounds.Height / 2 - radius,
                    2 * radius, 2 * radius);
                continue;
            }
            var radiusSize = new SizeF(9 * scale, 9 * scale);
            var shade = marked || active;
            using var fill = new SolidBrush(shade ? highContrast ? SystemColors.Highlight :
                Color.FromArgb(32, color) : UiTheme.Canvas);
            using var outline = new Pen(shade ? color : UiTheme.Border, shade ? 2.4f : 1.3f);
            g.FillRoundedRectangle(background, bounds, radiusSize);
            g.FillRoundedRectangle(fill, bounds, radiusSize);
            g.DrawRoundedRectangle(outline, bounds, radiusSize);
            var foreground = shade && highContrast ? SystemColors.HighlightText : UiTheme.Foreground;
            var text = Rectangle.Round(RectangleF.Inflate(bounds, -10 * scale, 0));
            if (marked)
            {
                var marker = new Rectangle(text.X, text.Y + (text.Height - (int)(27 * scale)) / 2,
                    (int)(27 * scale), (int)(27 * scale));
                g.FillEllipse(ink, marker);
                TextRenderer.DrawText(g, node == start ? "A" : "B", title, marker, UiTheme.Surface,
                    flags | TextFormatFlags.HorizontalCenter);
                var inset = (int)(34 * scale);
                text.X += inset;
                text.Width -= inset;
            }
            if (scale < 0.65f)
                TextRenderer.DrawText(g, node.Address, detail, text, foreground, flags);
            else
            {
                var name = node.Names.Count == 1 ? node.Caption : node.Address;
                var subtitle = node.Names.Count switch
                {
                    0 => node.Links.Count == 1 ? "1 link" : $"{node.Links.Count:N0} links",
                    1 => node.Address,
                    _ => node.Caption
                };
                text.Height /= 2;
                TextRenderer.DrawText(g, name, title, text, foreground, flags & ~TextFormatFlags.VerticalCenter |
                    TextFormatFlags.Bottom);
                text.Y += text.Height;
                TextRenderer.DrawText(g, subtitle, detail, text, shade ? foreground : UiTheme.Muted,
                    flags & ~TextFormatFlags.VerticalCenter);
            }
        }
        if (Focused)
            ControlPaint.DrawFocusRectangle(g, Rectangle.Inflate(ClientRectangle, -2, -2));
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            hint.Dispose();
        base.Dispose(disposing);
    }
}

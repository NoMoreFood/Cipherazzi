using System.ComponentModel;

namespace Cipherazzi.Viewer;

internal sealed class PropertyInspector : UserControl
{
    private sealed class CertificateButton : CommandButton
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);

            // Draw the open glyph independently of text padding at the native category row height.
            var side = Math.Min(Width, Height) - 6 * DeviceDpi / UiTheme.DefaultDpiF;
            if (side <= 0)
                return;
            var scale = side / 16;
            var left = (Width - side) / 2;
            var top = (Height - side) / 2;
            PointF At(float x, float y) => new(left + x * scale, top + y * scale);
            e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using var pen = new Pen(Enabled ? ForeColor : UiTheme.Muted,
                Math.Max(1, DeviceDpi / UiTheme.DefaultDpiF));
            e.Graphics.DrawLines(pen, [At(11, 7), At(11, 14), At(2, 14), At(2, 5), At(7, 5)]);
            e.Graphics.DrawLine(pen, At(6, 10), At(14, 2));
            e.Graphics.DrawLines(pen, [At(9, 2), At(14, 2), At(14, 7)]);
        }
    }

    private sealed class Values(List<ObservationProperty> values) : CustomTypeDescriptor
    {
        public List<ObservationProperty> Items { get; set; } = values;
        private readonly PropertyDescriptorCollection properties =
            new(values.Select((item, index) => new Field(item, index)).ToArray(), readOnly: true);

        public override object GetPropertyOwner(PropertyDescriptor? descriptor) => this;
        public override PropertyDescriptorCollection GetProperties() => properties;
        public override PropertyDescriptorCollection GetProperties(Attribute[]? attributes) => properties;
    }

    private sealed class Field(ObservationProperty item, int index) :
        PropertyDescriptor(index.ToString(), [new CategoryAttribute(item.Category),
            new DisplayNameAttribute(item.Name), new DescriptionAttribute(item.Evidence)])
    {
        public override Type ComponentType => typeof(Values);
        public override string Category => item.Category;
        public override string DisplayName => item.Name;
        public override string Description => item.Evidence;
        public override Type PropertyType => typeof(string);
        public override bool IsReadOnly => true;
        public override bool CanResetValue(object component) => false;
        public override object GetValue(object? component) =>
            EvidenceLabels.Format(component is Values owner ? owner.Items[index].Value : item.Value);
        public override void ResetValue(object component) { }
        public override void SetValue(object? component, object? value) { }
        public override bool ShouldSerializeValue(object component) => false;
    }

    private readonly PropertyGrid grid = new()
    {
        Dock = DockStyle.Fill,
        PropertySort = PropertySort.Categorized,
        ToolbarVisible = false,
        HelpVisible = true,
        AccessibleName = "Selected Observation Properties"
    };
    private readonly Label caption = new()
    {
        Dock = DockStyle.Top,
        AutoEllipsis = true,
        Height = 24,
        Padding = new Padding(4, 0, 4, 0),
        TextAlign = ContentAlignment.MiddleLeft,
        UseMnemonic = false
    };
    private readonly Label overview = new()
    {
        Dock = DockStyle.Top,
        AutoEllipsis = true,
        Visible = false,
        UseMnemonic = false,
        Padding = new Padding(4, 2, 4, 4),
        TextAlign = ContentAlignment.TopLeft,
        AccessibleName = "Evidence Overview"
    };
    private readonly Control viewport;
    private readonly ToolTip hints = new();
    private readonly Dictionary<string, CommandButton> certificateButtons = [];
    private readonly Dictionary<string, AccessibleObject> certificateHeaders = [];
    private string identity = "";
    private List<ObservationProperty> values = [];
    private bool certificateBusy;
    private bool certificatePositionPending;
    public string Summary => caption.Text;
    public PropertyGrid Grid => grid;
    public event Action<string>? CertificateRequested;
    [Browsable(false), DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool CertificateBusy
    {
        get => certificateBusy;
        set
        {
            certificateBusy = value;
            foreach (var button in certificateButtons.Values)
                button.Enabled = !value;
        }
    }

    public PropertyInspector()
    {
        Dock = DockStyle.Fill;
        Controls.Add(grid);
        Controls.Add(overview);
        Controls.Add(caption);
        viewport = grid.Controls.Cast<Control>().Single(child =>
            child.AccessibilityObject.Role == AccessibleRole.Table);
        viewport.Invalidated += (_, _) =>
        {
            // Native property-grid painting does not raise Paint; defer until scrolling and expansion finish.
            if (certificatePositionPending || certificateButtons.Count == 0 || !IsHandleCreated || Disposing)
                return;
            certificatePositionPending = true;
            BeginInvoke(() =>
            {
                certificatePositionPending = false;
                PositionCertificateButtons();
            });
        };
        viewport.Layout += (_, _) => PositionCertificateButtons();
        grid.SelectedGridItemChanged += (_, _) => PositionCertificateButtons();
        var menu = new ContextMenuStrip();
        var copy = menu.Items.Add("Copy &Value");
        copy.Click += (_, _) =>
        {
            if (grid.SelectedGridItem?.Value is string value)
                Clipboard.SetText(value);
        };
        var all = menu.Items.Add("Copy &All Properties");
        all.Click += (_, _) => Clipboard.SetText(string.Join(Environment.NewLine,
            values.Select(item => $"{item.Category} / {item.Name}: {item.Value}")));
        menu.Items.Add(new ToolStripSeparator());
        var expand = menu.Items.Add("&Expand All");
        expand.Click += (_, _) =>
        {
            grid.ExpandAllGridItems();
            PositionCertificateButtons();
        };
        var collapse = menu.Items.Add("&Collapse All");
        collapse.Click += (_, _) =>
        {
            grid.CollapseAllGridItems();
            PositionCertificateButtons();
        };
        menu.Opening += (_, e) =>
        {
            copy.Visible = grid.SelectedGridItem?.Value is string { Length: > 0 };
            all.Visible = values.Count > 0;
            expand.Enabled = collapse.Enabled = values.Count > 0;
            e.Cancel = !copy.Visible && !all.Visible;
        };
        grid.ContextMenuStrip = menu;
        FontChanged += (_, _) => UpdateTextMetrics();
        DpiChangedAfterParent += (_, _) => UpdateTextMetrics();
        SizeChanged += (_, _) => UpdateTextMetrics();
    }

    private void UpdateTextMetrics()
    {
        caption.Height = Font.Height + 6 * DeviceDpi / UiTheme.DefaultDpi;

        // Keep property rows usable when the inspector is compact; the full overview remains in its tooltip.
        var padding = 6 * DeviceDpi / UiTheme.DefaultDpi;
        var lines = Math.Min(Math.Clamp(overview.Text.Count(character => character == '\n') + 1, 1, 3),
            Math.Max(0, (Height - caption.Height - Font.Height * 4 - padding) / Font.Height));
        overview.Height = Font.Height * lines + padding;
        overview.Visible = overview.Text.Length > 0 && lines > 0;
        grid.HelpVisible = grid.Height >= Font.Height * 13;
    }

    public void ShowObservation(ConnectionRow row, List<ObservationProperty> certificateProperties,
        string[] certificates)
    {
        // Summarize the current observation, which may refresh while certificate metadata loads.
        var protocol = row.Value("Protocol");
        var http = protocol == "HTTP";
        var title = row.Display("Peer") + " · " + (http ? "HTTP — Unencrypted" : row.Display("Tls"));
        var authentication = row.Display("EndpointSignature");
        if (authentication is EvidenceLabels.NotObserved or EvidenceLabels.NotApplicable)
            authentication = row.Display(protocol == "SSH" ? "Authentication" : "Signature");
        var cipher = row.Display("Cipher");
        if (cipher == EvidenceLabels.NotObserved)
            cipher = row.Display("Encryption");
        var keys = row.Display("Group");
        var classification = row.Display("GroupClass");
        if (keys != classification)
            keys += $" ({classification})";
        var summary = "Protocol / Algorithm Findings: " + row.Display("Findings") +
            (http ? $"\nHTTP Protection: {row.Display("Encryption")}\n{row.Display("Confirmation")}" :
                $"\nCipher: {cipher} · Keys: {keys}" +
                $"\nHandshake Auth: {authentication} · Endpoint: {row.Display("Confirmation")}");
        if (protocol == "Unknown")
            title += " · " + row.State;
        Show(row.Id.ToString(), title, [.. row.Properties, .. certificateProperties], certificates, summary);
    }

    public void Show(string key, string title, List<ObservationProperty> properties, string[]? certificates = null,
        string summary = "")
    {
        caption.Text = title;
        overview.Text = summary;
        overview.AccessibleDescription = summary;
        hints.SetToolTip(caption, summary.Length > 0 ? title + "\n" + summary : title);
        hints.SetToolTip(overview, summary);
        UpdateTextMetrics();
        UpdateCertificateButtons(properties, certificates ?? []);
        var same = identity == key;
        if (same && values.SequenceEqual(properties))
            return;

        // A live count or timestamp change can reuse the selected object's fields and scroll position.
        if (same && grid.SelectedObject is Values current && values.Count == properties.Count &&
            values.Zip(properties).All(pair => pair.First.Category == pair.Second.Category &&
                pair.First.Name == pair.Second.Name && pair.First.Evidence == pair.Second.Evidence))
        {
            current.Items = values = properties;
            grid.Refresh();
            return;
        }

        // Keep only the selection path and the current record's expansion state across a grid rebuild.
        var selected = grid.SelectedGridItem;
        var propertyName = selected?.GridItemType == GridItemType.Property ? selected.Label : null;
        var categoryName = propertyName is null ? selected?.Label : selected?.Parent?.Label;
        var expanded = new HashSet<string>();
        var root = selected;
        while (root?.Parent is { } parent)
            root = parent;
        if (same && root is not null)
            foreach (GridItem category in root.GridItems)
                if (category.Expanded)
                    expanded.Add(category.Label ?? "");

        identity = key;
        values = properties;
        grid.SelectedObject = properties.Count == 0 ? null : new Values(properties);
        root = grid.SelectedGridItem;
        while (root?.Parent is { } parent)
            root = parent;
        if (root is not null)
        {
            // A collapsed category still exposes its children, but only the header can be selected.
            GridItem? target = null;
            foreach (GridItem category in root.GridItems)
            {
                category.Expanded = same ? expanded.Contains(category.Label ?? "") :
                    category.Label is "Connection" or "Server Selection" or "PQC Evidence" or "Endpoint Evidence" or
                        "SSH Negotiation" or "VPN Evidence" or "OpenVPN Control TLS" or
                        "Raw Classification" or "Raw Endpoint" or
                        "Cohort" or "Key Establishment" or "Server Authentication" or
                        "Certificate" or "Inventory" or "Policy";
                if (category.Label != categoryName)
                    continue;
                target = category;
                if (category.Expanded && propertyName is not null)
                    target = category.GridItems.Cast<GridItem>()
                        .FirstOrDefault(item => item.Label == propertyName, category);
            }
            target?.Select();
        }
        PositionCertificateButtons();
    }

    private void UpdateCertificateButtons(List<ObservationProperty> properties, string[] certificates)
    {
        if (certificateButtons.Count == 0 && certificates.Length == 0)
            return;

        // Only linked, unambiguous certificates offer a native viewer action.
        var categories = properties.Select(item => item.Category).ToHashSet();
        var hashes = new Dictionary<string, string>();
        foreach (var reference in certificates.Take(Insights.MaximumCertificateReferences))
        {
            var parts = reference.Split('|', 2);
            var category = Insights.CertificateCategory(parts[0]);
            if (parts.Length != 2 || parts[1].Length == 0 || !categories.Contains(category))
                continue;
            if (!hashes.TryAdd(category, parts[1]) &&
                !hashes[category].Equals(parts[1], StringComparison.OrdinalIgnoreCase))
                hashes[category] = "";
        }
        foreach (var category in certificateButtons.Keys.ToArray())
        {
            if (hashes.GetValueOrDefault(category) is { Length: > 0 })
                continue;
            var button = certificateButtons[category];
            hints.SetToolTip(button, null);
            button.Dispose();
            certificateButtons.Remove(category);
            certificateHeaders.Remove(category);
        }
        foreach (var (category, hash) in hashes)
        {
            if (hash.Length == 0)
                continue;
            if (!certificateButtons.TryGetValue(category, out var button))
            {
                button = new CertificateButton
                {
                    Visible = false,
                    Cursor = Cursors.Hand,
                    AccessibleName = "Open " + category,
                    AccessibleDescription = "Open this certificate in the Windows certificate viewer."
                };
                button.FlatAppearance.BorderSize = 0;
                button.Click += (_, _) =>
                {
                    if (button.Tag is string fingerprint)
                        CertificateRequested?.Invoke(fingerprint);
                };
                certificateButtons.Add(category, button);
                Controls.Add(button);
                hints.SetToolTip(button, "Open " + category + " in Windows Certificate Viewer");
                UiTheme.Apply(button);
                button.BringToFront();
            }
            button.Tag = hash;
            button.Enabled = !certificateBusy;
        }
    }

    private void PositionCertificateButtons()
    {
        if (certificateButtons.Count == 0 || !viewport.IsHandleCreated)
            return;

        // Use current public accessibility bounds so actions follow native category expansion and scrolling.
        certificateHeaders.Clear();
        var accessible = viewport.AccessibilityObject;
        var count = accessible.GetChildCount();
        for (var index = 0; index < count && certificateHeaders.Count < certificateButtons.Count; ++index)
            if (accessible.GetChild(index) is { Role: AccessibleRole.ButtonDropDownGrid, Name: { } name } header &&
                certificateButtons.ContainsKey(name))
                certificateHeaders[name] = header;
        var visible = RectangleToClient(viewport.RectangleToScreen(viewport.ClientRectangle));
        using var categoryFont = new Font(viewport.Font, FontStyle.Bold);
        foreach (var (category, button) in certificateButtons)
        {
            var bounds = certificateHeaders.TryGetValue(category, out var header) ?
                RectangleToClient(header.Bounds) : Rectangle.Empty;
            if (bounds.Height < viewport.Font.Height || !visible.Contains(bounds))
            {
                button.Visible = false;
                continue;
            }

            // Keep the action beside the bold label, allowing room for the native expansion glyph and text padding.
            var left = bounds.Left + LogicalToDeviceUnits(24) + TextRenderer.MeasureText(category, categoryFont).Width;
            var side = bounds.Height - 2;
            var target = new Rectangle(left, bounds.Top + 1, side, side);
            button.Visible = bounds.Contains(target);
            if (!button.Visible)
                continue;
            button.Bounds = target;
            button.BackColor = grid.LineColor;
            button.ForeColor = grid.CategoryForeColor;
        }
    }

    public void Clear(string message) => Show("", message, []);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            hints.Dispose();
        base.Dispose(disposing);
    }
}

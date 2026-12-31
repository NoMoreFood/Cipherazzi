using System.Runtime.InteropServices;
using Microsoft.Win32;
using CheckBoxState = System.Windows.Forms.VisualStyles.CheckBoxState;

namespace Cipherazzi.Viewer;

internal class CommandButton : Button
{
    public static CommandButton NewerPage() => new() { Text = "&Newer", AutoSize = true, Enabled = false };
    public static CommandButton OlderPage() => new() { Text = "Ol&der", AutoSize = true, Enabled = false };

    public CommandButton()
    {
        AutoSizeMode = AutoSizeMode.GrowAndShrink;

        // Initialize custom colors before the button inherits its parent's palette.
        BackColor = UiTheme.Surface;
        ForeColor = UiTheme.Foreground;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        if (Enabled || !UiTheme.Dark)
            return;

        // Retain a legible disabled label when the native flat button uses a light-theme text color.
        var bounds = ClientRectangle;
        bounds.Inflate(-2, -2);
        using var surface = new SolidBrush(BackColor);
        e.Graphics.FillRectangle(surface, bounds);
        var flags = TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis;
        if (!ShowKeyboardCues)
            flags |= TextFormatFlags.HidePrefix;
        TextRenderer.DrawText(e.Graphics, Text, Font, bounds, UiTheme.Muted, flags);
    }
}

internal sealed class OptionCheckBox : CheckBox
{
    protected override void OnPaint(PaintEventArgs e)
    {
        // Let WinForms draw the glyph using this control's window theme.
        base.OnPaint(e);
        if (Enabled || SystemInformation.HighContrast)
            return;

        // Replace only the disabled caption with the theme's readable secondary text.
        var state = Checked ? CheckBoxState.CheckedDisabled : CheckBoxState.UncheckedDisabled;
        var glyph = CheckBoxRenderer.GetGlyphSize(e.Graphics, state);
        var bounds = Rectangle.FromLTRB(glyph.Width + 3 * DeviceDpi / UiTheme.DefaultDpi, 0, Width, Height);
        using var background = new SolidBrush(BackColor);
        e.Graphics.FillRectangle(background, bounds);
        var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine;
        if (!ShowKeyboardCues)
            flags |= TextFormatFlags.HidePrefix;
        TextRenderer.DrawText(e.Graphics, Text, Font, bounds, UiTheme.Muted, flags);
    }
}

internal sealed class OptionList : CheckedListBox
{
    protected override void OnDrawItem(DrawItemEventArgs e)
    {
        // The selected drawing flag overrides both supplied colors with the system highlight palette.
        if (UiTheme.Dark && (e.State & DrawItemState.Selected) != 0)
            e = new DrawItemEventArgs(e.Graphics, e.Font, e.Bounds, e.Index,
                e.State & ~DrawItemState.Selected, UiTheme.Foreground, UiTheme.Selection);
        base.OnDrawItem(e);
    }
}

internal sealed class InputTextBox : TextBox
{
    public InputTextBox()
    {
        AutoSize = false;
        Height = PreferredHeight;
    }

    protected override void OnFontChanged(EventArgs e)
    {
        base.OnFontChanged(e);

        // Keep the height used by table layouts synchronized with the native edit control.
        Height = PreferredHeight;
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        Height = PreferredHeight;
    }

    protected override void WndProc(ref Message m)
    {
        const int Paint = 0x000F, PrintClient = 0x0318;
        if (m.Msg is not (Paint or PrintClient) || PlaceholderText.Length == 0 || Focused || TextLength != 0)
        {
            base.WndProc(ref m);
            return;
        }

        // WinForms draws its placeholder against the client edge. Let Windows handle editing and selection.
        SetStyle(ControlStyles.UserPaint, true);
        try { base.WndProc(ref m); }
        finally { SetStyle(ControlStyles.UserPaint, false); }
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        // Use the native text area so the hint follows the edit margins after font and DPI changes.
        const int GetRect = 0x00B2;
        SendMessage(Handle, GetRect, 0, out var rect);
        var bounds = Rectangle.FromLTRB(rect.Left, rect.Top, rect.Right, rect.Bottom);
        e.Graphics.Clear(BackColor);
        TextRenderer.DrawText(e.Graphics, PlaceholderText, Font, bounds, SystemColors.GrayText,
            TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix |
            TextFormatFlags.NoPadding);
    }

    private readonly record struct EditRect(int Left, int Top, int Right, int Bottom);

    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern nint SendMessage(nint window, int message, nint wparam, out EditRect rect);
}

// Tracks the cursor that starts each visited page; page 0 holds the newest rows.
internal sealed class PageNavigator<TCursor>(TCursor newest)
{
    private readonly List<TCursor> cursors = [newest];
    public int Page { get; private set; }
    public int PageNumber => Page + 1;
    public TCursor Cursor => cursors[Page];
    public bool HasNewer => Page > 0;

    public string Summary(int count, string unit) =>
        $"{count:N0} {unit}{(count == 1 ? "" : "s")} · Page {PageNumber}";

    public void UpdateButtons(Button newer, Button older, bool hasMore)
    {
        newer.Enabled = HasNewer;
        older.Enabled = hasMore;
    }

    public void Reset()
    {
        Page = 0;
        cursors.RemoveRange(1, cursors.Count - 1);
    }

    public void BindButtons<TRow>(Button newer, Button older, Func<IReadOnlyList<TRow>> rows,
        Func<TRow, TCursor> cursor, Action refresh)
    {
        newer.Click += (_, _) =>
        {
            newer.Enabled = older.Enabled = false;
            Newer();
            refresh();
        };
        older.Click += (_, _) =>
        {
            var current = rows();
            if (current.Count == 0)
                return;
            newer.Enabled = older.Enabled = false;
            Older(cursor(current[^1]));
            refresh();
        };
    }

    public void Newer()
    {
        if (HasNewer)
            --Page;
    }

    public void Older(TCursor next)
    {
        cursors.RemoveRange(Page + 1, cursors.Count - Page - 1);
        cursors.Add(next);
        ++Page;
    }
}

internal sealed class ChoiceBox : ComboBox
{
    public ChoiceBox()
    {
        DropDownStyle = ComboBoxStyle.DropDownList;
        DrawMode = DrawMode.OwnerDrawFixed;
        FlatStyle = FlatStyle.Flat;
    }

    public void AutoFitItems()
    {
        FontChanged += (_, _) => FitItems();
        DpiChangedAfterParent += (_, _) => FitItems();
        FitItems();
    }

    public void FitItems(int extraPadding = 0)
    {
        if (Items.Count == 0) return;
        var padding = extraPadding > 0 ? extraPadding : 32 * DeviceDpi / UiTheme.DefaultDpi;
        var width = Items.Cast<object>()
            .Max(item => TextRenderer.MeasureText(GetItemText(item), Font).Width) + padding;
        MinimumSize = new Size(width, 0);
        Width = width;
    }

    public override Size GetPreferredSize(Size proposedSize)
    {
        // Include the drawn item's padding in the row height measured by native layouts.
        var size = base.GetPreferredSize(proposedSize);
        size.Height = PreferredHeight + Math.Max(0, ItemHeight - Font.Height);
        return size;
    }

    protected override void OnFontChanged(EventArgs e)
    {
        base.OnFontChanged(e);
        ItemHeight = Font.Height + 4 * DeviceDpi / UiTheme.DefaultDpi;
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        ItemHeight = Font.Height + 4 * DeviceDpi / UiTheme.DefaultDpi;
    }

    protected override void OnDrawItem(DrawItemEventArgs e)
    {
        // Paint both the selected value and dropdown items with the active palette.
        var selected = (e.State & DrawItemState.Selected) != 0 &&
            (e.State & DrawItemState.ComboBoxEdit) == 0;
        using var fill = new SolidBrush(selected ? UiTheme.Selection : UiTheme.Surface);
        e.Graphics.FillRectangle(fill, e.Bounds);
        var bounds = e.Bounds;
        bounds.Inflate(-3 * DeviceDpi / UiTheme.DefaultDpi, 0);
        TextRenderer.DrawText(e.Graphics, e.Index >= 0 ? GetItemText(Items[e.Index]) : Text, Font, bounds,
            !Enabled ? UiTheme.Muted : selected && SystemInformation.HighContrast ? SystemColors.HighlightText :
                UiTheme.Foreground,
            TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        e.DrawFocusRectangle();
    }
}

internal sealed class WorkspaceTabs : TabControl
{
    public WorkspaceTabs()
    {
        // Keep native tab navigation and accessibility while painting a consistent workspace surface.
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
            ControlStyles.OptimizedDoubleBuffer, true);
        Padding = new Point(8, 6);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        e.Graphics.Clear(UiTheme.Canvas);
        var underline = LogicalToDeviceUnits(2);
        for (var index = 0; index < TabCount; ++index)
        {
            // Separate neighboring tabs and reserve the accent for the selected page.
            var bounds = GetTabRect(index);
            bounds.Inflate(-1, 0);
            var selected = SelectedIndex == index;
            var foreground = selected && SystemInformation.HighContrast ?
                SystemColors.HighlightText : UiTheme.Foreground;
            using var fill = new SolidBrush(selected ? UiTheme.Selection : UiTheme.Surface);
            e.Graphics.FillRectangle(fill, bounds);
            ControlPaint.DrawBorder(e.Graphics, bounds, UiTheme.Border, ButtonBorderStyle.Solid);
            var text = bounds;
            text.Inflate(-3, -underline);
            TextRenderer.DrawText(e.Graphics, TabPages[index].Text, Font, text, foreground, TextFormatFlags.SingleLine |
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            if (selected)
            {
                using var accent = new SolidBrush(UiTheme.Accent);
                e.Graphics.FillRectangle(accent, bounds.Left, bounds.Bottom - underline, bounds.Width, underline);
                if (Focused)
                    ControlPaint.DrawFocusRectangle(e.Graphics, text, foreground, fill.Color);
            }
        }
    }
}

internal static class UiLayout
{
    internal static Func<Form, Control, DialogResult> ShowDialog { get; set; } =
        (dialog, owner) => dialog.ShowDialog(owner);

    // Divide the remaining width equally after the other columns have measured their controls.
    public static void StretchColumns(this TableLayoutPanel panel, params ReadOnlySpan<int> columns)
    {
        for (var index = 0; index < panel.ColumnCount; ++index)
            panel.ColumnStyles.Add(columns.Contains(index) ? new ColumnStyle(SizeType.Percent, 100f / columns.Length) :
                new ColumnStyle(SizeType.AutoSize));
    }

    public static void StretchRow(this TableLayoutPanel panel, int contentRow)
    {
        for (var row = 0; row < panel.RowCount; ++row)
            panel.RowStyles.Add(row == contentRow ? new RowStyle(SizeType.Percent, 100) :
                new RowStyle(SizeType.AutoSize));
    }

    public static SplitContainer Split(Orientation orientation, Size size, int distance,
        int firstMinimum = 100, int secondMinimum = 120) => new()
    {
        Dock = DockStyle.Fill,
        Orientation = orientation,
        SplitterWidth = 5,
        Size = size,
        SplitterDistance = distance,
        Panel1MinSize = firstMinimum,
        Panel2MinSize = secondMinimum
    };

    public static void SetHints(this ToolTip hints, params (Control Control, string Hint)[] entries)
    {
        foreach (var (control, hint) in entries)
        {
            // Separate sentences in longer hints while keeping continuous text for screen readers.
            var text = hint.Length > 80 ? hint.Replace(". ", ".\r\n") : hint;
            hints.SetToolTip(control, text);
            control.AccessibleDescription = hint;
            if (control is NumericUpDown)
                foreach (Control part in control.Controls)
                    hints.SetToolTip(part, text);
        }
    }

    public static ToolTip DialogHints(Form owner)
    {
        var hints = new ToolTip { AutoPopDelay = UiTheme.ToolTipAutoPopDelayMs, ShowAlways = true };
        owner.Disposed += (_, _) => hints.Dispose();
        return hints;
    }

    // Disabled buttons and checkboxes send mouse input to their container.
    public static void ExplainDisabled(this ToolTip hints, Control parent)
    {
        parent.MouseMove += (_, e) =>
        {
            var child = parent.GetChildAtPoint(e.Location, GetChildAtPointSkip.Invisible);
            var text = child is { Enabled: false } ? hints.GetToolTip(child) : "";
            if (hints.GetToolTip(parent) != text)
                hints.SetToolTip(parent, text);
        };
        parent.MouseLeave += (_, _) => hints.SetToolTip(parent, null);
    }

    public static Label FieldLabel(this ToolTip hints, string caption, Control input, string hint)
    {
        var label = new Label
        {
            Text = caption,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 4, 10, 4)
        };
        input.AccessibleName ??= caption.Replace("&", "");
        hints.SetHints((label, hint), (input, hint));
        return label;
    }

    public static Label Heading(Control owner, string text)
    {
        var label = new Label
        {
            Text = text,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 9, 0, 4)
        };
        UiTheme.BoldHeading(owner, label);
        return label;
    }

    public static void TrackTextMetrics(Form form, Action update)
    {
        form.FontChanged += (_, _) => update();
        form.DpiChanged += (_, _) => update();
        update();
    }

    public static int DialogWidth(Form dialog, int width)
    {
        var scale = Math.Max(1, dialog.Font.SizeInPoints / UiTheme.BaseFontSize);
        var pixels = dialog.LogicalToDeviceUnits((int)Math.Round(width * scale));
        return Math.Min(pixels, Screen.FromControl(dialog).WorkingArea.Width);
    }

    public static void ConfigureDialog(Form dialog, int minimumWidth)
    {
        dialog.Font = new Font(UiTheme.BaseFontFamily, UiTheme.BaseFontSize);
        dialog.AutoScaleMode = AutoScaleMode.Dpi;
        dialog.AutoScaleDimensions = new SizeF(UiTheme.DefaultDpi, UiTheme.DefaultDpi);
        dialog.AutoSize = true;
        dialog.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        dialog.StartPosition = FormStartPosition.CenterParent;
        dialog.ShowInTaskbar = false;
        dialog.FormBorderStyle = FormBorderStyle.FixedDialog;
        dialog.MinimizeBox = dialog.MaximizeBox = false;
        dialog.Padding = new Padding(12);
        dialog.AutoScroll = true;

        // Keep expanded fields reachable on a short display.
        TrackTextMetrics(dialog, () =>
        {
            dialog.MaximumSize = Screen.FromControl(dialog).WorkingArea.Size;
            dialog.MinimumSize = new Size(DialogWidth(dialog, minimumWidth), 0);
        });
        dialog.SizeChanged += (_, _) =>
        {
            if (!dialog.Visible)
                return;
            var work = Screen.FromControl(dialog).WorkingArea;
            if (work.Contains(dialog.Location) && dialog.Bottom > work.Bottom)
                dialog.Top = work.Bottom - dialog.Height;
        };
    }

    public static TableLayoutPanel DialogFields(int rows, int columns = 2)
    {
        var fields = new TableLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, ColumnCount = columns, RowCount = rows, Margin = Padding.Empty
        };
        fields.StretchColumns(1);
        for (var row = 0; row < rows; ++row)
            fields.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        return fields;
    }

    public static void AddField(this TableLayoutPanel fields, string caption, Control input, int row,
        ToolTip hints, string hint, Control? content = null)
    {
        fields.Controls.Add(hints.FieldLabel(caption, input, hint), 0, row);
        var control = content ?? input;
        control.Margin = new Padding(0, 3, 0, 3);
        if (control is TextBox { Multiline: false } or ComboBox or DateTimePicker)
            control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        else if (control is NumericUpDown)
            control.Anchor = AnchorStyles.Left;
        else
            control.Dock = DockStyle.Fill;
        fields.Controls.Add(control, 1, row);
    }

    public static void AddWide(this TableLayoutPanel fields, Control control, int row)
    {
        fields.Controls.Add(control, 0, row);
        fields.SetColumnSpan(control, fields.ColumnCount);
    }

    public static TableLayoutPanel DialogButtons(out CommandButton cancel, CommandButton action,
        params CommandButton[] secondary)
    {
        // Separate file and reset commands from the primary action and Cancel.
        var panel = new TableLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, ColumnCount = secondary.Length + 3,
            Margin = new Padding(0, 8, 0, 0)
        };
        panel.StretchColumns(secondary.Length);
        cancel = new CommandButton { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
        for (var index = 0; index < secondary.Length; ++index)
        {
            secondary[index].Margin = new Padding(0, 0, 6, 0);
            panel.Controls.Add(secondary[index], index, 0);
        }
        action.MinimumSize = cancel.MinimumSize = new Size(76, 0);
        action.Margin = new Padding(6, 0, 6, 0);
        cancel.Margin = Padding.Empty;
        panel.Controls.Add(action, secondary.Length + 1, 0);
        panel.Controls.Add(cancel, secondary.Length + 2, 0);
        return panel;
    }

    public static void ShowPreviewContent(Form dialog, Control content, string hint)
    {
        var close = new CommandButton
        {
            Text = "Close",
            AutoSize = true,
            MinimumSize = new Size(76, 0),
            DialogResult = DialogResult.Cancel,
            Anchor = AnchorStyles.Right,
            Margin = new Padding(0, 8, 0, 0)
        };
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.StretchRow(0);
        layout.Controls.Add(content, 0, 0);
        layout.Controls.Add(close, 0, 1);
        dialog.Controls.Add(layout);
        dialog.CancelButton = close;
        DialogHints(dialog).SetHints((content, hint), (close, "Close this window and return to the viewer (Esc)."));
    }

    public const string DatabaseFilter = "SQLite Databases|*.db;*.sqlite;*.sqlite3|All Files|*.*";

    public static Control FilePicker(Form owner, InputTextBox text, ToolTip hints, string hint,
        Func<FileDialog> create, string caption = "Browse…")
    {
        var row = new TableLayoutPanel { AutoSize = true, ColumnCount = 2, Dock = DockStyle.Fill };
        row.StretchColumns(0);
        text.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        text.Margin = new Padding(0, 3, 8, 3);
        var browse = new CommandButton
        {
            Text = caption, AccessibleName = "Browse for " + text.AccessibleName,
            AutoSize = true, Margin = new Padding(0, 3, 0, 3)
        };
        hints.SetHints((browse, hint));
        browse.Click += (_, _) =>
        {
            using var dialog = create();
            if (dialog.ShowDialog(owner) == DialogResult.OK)
                text.Text = dialog.FileName;
        };
        row.Controls.Add(text, 0, 0);
        row.Controls.Add(browse, 1, 0);
        return row;
    }
}

internal sealed class EmptyState : UserControl
{
    private readonly Label heading = new() { AutoSize = true, Anchor = AnchorStyles.None, UseMnemonic = false };
    private readonly Label message = new()
    {
        AutoSize = true,
        Anchor = AnchorStyles.None,
        TextAlign = ContentAlignment.TopCenter,
        UseMnemonic = false
    };
    private readonly CommandButton action = new() { AutoSize = true, Anchor = AnchorStyles.None, Visible = false };
    private Action? requested;

    public EmptyState()
    {
        Dock = DockStyle.Fill;
        var content = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5 };
        content.ColumnStyles.Add(new(SizeType.Percent, 100));
        content.RowStyles.Add(new(SizeType.Percent, 50));
        content.RowStyles.Add(new(SizeType.AutoSize));
        content.RowStyles.Add(new(SizeType.AutoSize));
        content.RowStyles.Add(new(SizeType.AutoSize));
        content.RowStyles.Add(new(SizeType.Percent, 50));
        UiTheme.BoldHeading(this, heading);
        heading.Margin = new Padding(12, 6, 12, 6);
        message.Margin = new Padding(12, 0, 12, 8);
        action.Margin = new Padding(12, 0, 12, 6);
        content.Controls.Add(heading, 0, 1);
        content.Controls.Add(message, 0, 2);
        content.Controls.Add(action, 0, 3);
        Controls.Add(content);
        action.Click += (_, _) => requested?.Invoke();
        FontChanged += (_, _) => UpdateMetrics();
        SizeChanged += (_, _) => UpdateMetrics();
        DpiChangedAfterParent += (_, _) => UpdateMetrics();
        UpdateMetrics();
    }

    public void Set(string title, string explanation, string actionText = "", Action? callback = null)
    {
        heading.Text = title;
        message.Text = explanation;
        requested = callback;
        action.Text = actionText;
        action.Visible = callback is not null && actionText.Length > 0;
        AccessibleName = title;
        AccessibleDescription = explanation;
    }

    private void UpdateMetrics()
    {
        var width = Math.Max(1,
            Math.Min(Width - 32 * DeviceDpi / UiTheme.DefaultDpi, 520 * DeviceDpi / UiTheme.DefaultDpi));
        heading.MaximumSize = message.MaximumSize = new Size(width, 0);
    }
}

internal sealed class EvidenceCard : TableLayoutPanel
{
    private readonly Label heading = new() { AutoSize = true, Dock = DockStyle.Fill, UseMnemonic = false };
    private readonly Label value = new() { AutoSize = true, Dock = DockStyle.Fill, UseMnemonic = false };
    private readonly Label evidence = new() { AutoSize = true, Dock = DockStyle.Fill, UseMnemonic = false };

    public EvidenceCard(string title, bool singleLine = false)
    {
        Dock = DockStyle.Fill;
        AutoSize = true;
        ColumnCount = 1;
        RowCount = 3;
        Padding = new Padding(8, 6, 8, 6);
        Margin = new Padding(3, 3, 3, 6);
        ColumnStyles.Add(new(SizeType.Percent, 100));
        for (var index = 0; index < 3; ++index)
            RowStyles.Add(new(SizeType.AutoSize));
        UiTheme.BoldHeading(this, heading);
        heading.Text = title;
        if (singleLine)
        {
            value.AutoSize = evidence.AutoSize = false;
            value.AutoEllipsis = evidence.AutoEllipsis = true;
        }
        Controls.Add(heading, 0, 0);
        Controls.Add(value, 0, 1);
        Controls.Add(evidence, 0, 2);
        FontChanged += (_, _) => UpdateMetrics();
        SizeChanged += (_, _) => UpdateMetrics();
        UpdateMetrics();
    }

    public void Set(string result, string coverage)
    {
        value.Text = result;
        evidence.Text = coverage;
        AccessibleName = heading.Text;
        AccessibleDescription = result + ". " + coverage;
    }

    private void UpdateMetrics()
    {
        var width = Math.Max(1, Width - Padding.Horizontal - 6);
        foreach (var label in new[] { heading, value, evidence })
        {
            if (!label.AutoSize)
                label.MinimumSize = new Size(0, label.Font.Height + 2);
            label.MaximumSize = new Size(width, label.MinimumSize.Height);
        }
    }
}

internal static class UiTheme
{
    public const int DefaultDpi = 96;
    public const float DefaultDpiF = 96f;
    public const string BaseFontFamily = "Segoe UI";
    public const float BaseFontSize = 9f;
    public const int ToolTipAutoPopDelayMs = 15000;
    public static readonly TimeSpan CertificateLoadTimeout = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan LiveViewPollInterval = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan HealthRefreshInterval = TimeSpan.FromSeconds(5);
    private const int DwmUseImmersiveDarkMode = 20;
    private static readonly Icon ApplicationIcon = new(typeof(UiTheme), "Cipherazzi.ico");

    public static bool Dark { get; private set; }

    public static void BoldHeading(Control owner, Label heading)
    {
        Font MakeBold() => new(owner.Font, owner.Font.Style | FontStyle.Bold);
        var bold = MakeBold();
        heading.Font = bold;
        owner.FontChanged += (_, _) =>
        {
            var old = bold;
            heading.Font = bold = MakeBold();
            old.Dispose();
        };
        heading.Disposed += (_, _) => bold.Dispose();
    }
    public static Color Canvas => SystemInformation.HighContrast ? SystemColors.Control :
        Dark ? Color.FromArgb(20, 25, 34) : Color.FromArgb(245, 247, 250);
    public static Color Surface => SystemInformation.HighContrast ? SystemColors.Window :
        Dark ? Color.FromArgb(28, 35, 46) : Color.White;
    public static Color Foreground => SystemInformation.HighContrast ? SystemColors.WindowText :
        Dark ? Color.FromArgb(226, 232, 240) : Color.FromArgb(28, 42, 60);
    public static Color Muted => SystemInformation.HighContrast ? SystemColors.WindowText :
        Dark ? Color.FromArgb(161, 174, 194) : Color.FromArgb(87, 104, 124);
    public static Color Border => SystemInformation.HighContrast ? SystemColors.WindowText :
        Dark ? Color.FromArgb(56, 68, 85) : Color.FromArgb(222, 229, 237);
    public static Color Accent => SystemInformation.HighContrast ? SystemColors.Highlight :
        Dark ? Color.FromArgb(99, 179, 255) : Color.FromArgb(30, 105, 190);
    public static Color Selection => SystemInformation.HighContrast ? SystemColors.Highlight :
        Dark ? Color.FromArgb(39, 69, 104) : Color.FromArgb(218, 235, 254);
    public static Color Error => Dark ? Color.FromArgb(255, 160, 152) : Color.Firebrick;

    public static void Select(string theme)
    {
        var systemDark = Registry.GetValue(
            @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "AppsUseLightTheme", 1) is int value && value == 0;
        Dark = !SystemInformation.HighContrast && (theme == "Dark" || theme == "System" && systemDark);
        Application.SetColorMode(Dark ? SystemColorMode.Dark : SystemColorMode.Classic);
    }

    public static void Apply(Control root, string? theme = null)
    {
        if (theme is not null)
            Select(theme);
        root.SuspendLayout();
        root.BackColor = root is TextBoxBase or ListBox or ComboBox or NumericUpDown or EvidenceCard ||
            root.Parent is EvidenceCard ? Surface : Canvas;
        root.ForeColor = Foreground;
        if (root is Button button)
        {
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderColor = Border;
            button.BackColor = Surface;
            var spacing = button.DeviceDpi / DefaultDpiF;
            button.Padding = new Padding((int)(4 * spacing), (int)spacing, (int)(4 * spacing), (int)spacing);
        }
        if (root is TextBoxBase edit)
        {
            // The edit control's own inset leaves text touching the border; padding is lost when the font changes.
            edit.HandleCreated -= PadText;
            edit.HandleCreated += PadText;
            edit.DpiChangedAfterParent -= PadText;
            edit.DpiChangedAfterParent += PadText;
            edit.FontChanged -= PadText;
            edit.FontChanged += PadText;
            if (edit.IsHandleCreated)
                PadText(edit, EventArgs.Empty);
        }

        // Keep system rendering for controls without a custom disabled appearance.
        if (root is CheckBox and not OptionCheckBox or RadioButton)
            ((ButtonBase)root).FlatStyle = FlatStyle.System;
        if (root is SplitContainer split)
        {
            // Use the system resize pointer on the divider without inheriting it into either content pane.
            split.Cursor = split.IsSplitterFixed ? Cursors.Default :
                split.Orientation == Orientation.Horizontal ? Cursors.SizeNS : Cursors.SizeWE;
            split.Panel1.Cursor = split.Panel2.Cursor = Cursors.Default;
        }
        if (root is DataGridView grid)
        {
            grid.BackgroundColor = Surface;
            grid.GridColor = Border;
            grid.EnableHeadersVisualStyles = false;
            grid.DefaultCellStyle.BackColor = Surface;
            grid.DefaultCellStyle.ForeColor = Foreground;
            grid.DefaultCellStyle.SelectionBackColor = Selection;
            grid.DefaultCellStyle.SelectionForeColor = SystemInformation.HighContrast ?
                SystemColors.HighlightText : Foreground;
            grid.AlternatingRowsDefaultCellStyle.BackColor = SystemInformation.HighContrast ? Surface :
                Dark ? Color.FromArgb(31, 39, 51) :
                Color.FromArgb(248, 250, 253);
            grid.ColumnHeadersDefaultCellStyle.BackColor = SystemInformation.HighContrast ? Canvas :
                Dark ? Color.FromArgb(36, 46, 61) :
                Color.FromArgb(234, 239, 246);
            grid.ColumnHeadersDefaultCellStyle.ForeColor = Foreground;
            grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = grid.ColumnHeadersDefaultCellStyle.BackColor;
        }
        if (root is PropertyGrid properties)
        {
            properties.ViewBackColor = Surface;
            properties.ViewForeColor = Foreground;
            properties.HelpBackColor = Surface;
            properties.HelpForeColor = Foreground;
            properties.CategoryForeColor = Accent;
            properties.CategorySplitterColor = Border;
            properties.LineColor = Border;
            properties.CommandsBackColor = Surface;
            properties.CommandsForeColor = Foreground;
            properties.SelectedItemWithFocusBackColor = Selection;
            properties.SelectedItemWithFocusForeColor = SystemInformation.HighContrast ? SystemColors.HighlightText :
                Foreground;
        }
        foreach (Control child in root.Controls)
            Apply(child);
        if (root is Form form)
        {
            form.Icon = ApplicationIcon;
            void Caption()
            {
                var dark = Dark ? 1 : 0;
                DwmSetWindowAttribute(form.Handle, DwmUseImmersiveDarkMode, ref dark, sizeof(int));
            }
            if (form.IsHandleCreated)
                Caption();
            else
                form.HandleCreated += (_, _) => Caption();
        }
        root.ResumeLayout();
        root.Invalidate();
    }

    private static void PadText(object? sender, EventArgs e)
    {
        const int SetMargins = 0xD3, LeftAndRight = 3;
        if (sender is not TextBoxBase { IsHandleCreated: true } edit)
            return;
        var margin = 4 * edit.DeviceDpi / DefaultDpi;
        SendMessage(edit.Handle, SetMargins, LeftAndRight, margin | margin << 16);
    }

    [DllImport("user32.dll")]
    private static extern nint SendMessage(nint window, int message, nint wparam, nint lparam);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint window, int attribute, ref int value, int size);
}

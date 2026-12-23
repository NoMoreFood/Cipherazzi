using System.ComponentModel;
using System.Drawing.Design;
using System.Globalization;
using static Cipherazzi.Data.AlgorithmCatalog;

namespace Cipherazzi.Viewer;

internal sealed class AlgorithmEditor : UITypeEditor
{
    private static AlgorithmCatalog? Catalog(string? property) => property switch
    {
        nameof(CryptoPolicy.AllowedTlsCiphers) or nameof(CryptoPolicy.ProhibitedTlsCiphers) or
            nameof(CryptoPolicy.AllowedOpenVpnControlCiphers) => Ciphers,
        nameof(CryptoPolicy.AllowedGroups) => Groups,
        nameof(CryptoPolicy.AllowedServerSignatures) or nameof(CryptoPolicy.AllowedClientSignatures) => Signatures,
        nameof(CryptoPolicy.AllowedCertificateKeys) => CertificateKeys,
        nameof(CryptoPolicy.AllowedCertificateSignatures) => CertificateSignatures,
        nameof(CryptoPolicy.AllowedSmbCiphers) => SmbCiphers,
        nameof(CryptoPolicy.AllowedSmbSigningAlgorithms) => SmbSigning,
        _ => null
    };

    internal static PropertyDescriptor Decorate(PropertyDescriptor property) =>
        Catalog(property.Name) == null ? property : TypeDescriptor.CreateProperty(property.ComponentType, property,
            new EditorAttribute(typeof(AlgorithmEditor), typeof(UITypeEditor)),
            new TypeConverterAttribute(typeof(NamesConverter)));

    private static IEnumerable<string> Names(AlgorithmCatalog catalog, string value) =>
        value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(part => catalog.Find(part)?.Name ?? part);

    // Display known IDs as names while keeping the property editable for unregistered IDs and OIDs.
    private sealed class NamesConverter : StringConverter
    {
        public override object? ConvertTo(ITypeDescriptorContext? context, CultureInfo? culture, object? value,
            Type destinationType) =>
            destinationType == typeof(string) && value is string text &&
            Catalog(context?.PropertyDescriptor?.Name) is { } catalog ?
                string.Join(", ", Names(catalog, text)) : base.ConvertTo(context, culture, value, destinationType);
    }

    public override UITypeEditorEditStyle GetEditStyle(ITypeDescriptorContext? context) => UITypeEditorEditStyle.Modal;

    public override object? EditValue(ITypeDescriptorContext? context, IServiceProvider provider, object? value)
    {
        if (context?.Instance is not PoliciesView.PolicyEditor editor || context.PropertyDescriptor is not { } field ||
            Catalog(field.Name) is not { } catalog)
            return value;

        // Each alternative and the OpenVPN control channel have their own TLS version selection.
        var rule = field.Name == nameof(CryptoPolicy.AllowedOpenVpnControlCiphers) ?
            new TlsRequirements { MinimumTls = editor.Policy.MinimumOpenVpnTls } : editor.Set;
        var client = field.Name == nameof(CryptoPolicy.AllowedClientSignatures);
        var tls = catalog == Ciphers || catalog == Groups || catalog == Signatures;
        var title = field.Category == "Certificates" ? "Certificate " + field.DisplayName : field.DisplayName;
        if (tls)
            title += " — " + rule.VersionLabel();
        var selected = Names(catalog, value as string ?? "").ToHashSet(StringComparer.OrdinalIgnoreCase);
        var choices = catalog.Entries.Where(item => !tls || item.AppliesTo(rule.MinimumTls, rule.ExactTls, client))
            .OrderBy(item => item.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        using var dialog = new AlgorithmDialog(editor.Grid.Font, title, catalog, choices, selected);
        return UiLayout.ShowDialog(dialog, editor.Grid) == DialogResult.OK ?
            string.Join(",", selected.Order(StringComparer.OrdinalIgnoreCase)) : value;
    }
}

internal sealed class AlgorithmDialog : Form
{
    private sealed record Choice(string Name, string Label)
    {
        public override string ToString() => Label;
    }

    public AlgorithmDialog(Font font, string title, AlgorithmCatalog catalog, Algorithm[] choices,
        HashSet<string> selected)
    {
        Text = title;
        Font = font;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(UiTheme.DefaultDpi, UiTheme.DefaultDpi);
        var work = Screen.FromControl(this).WorkingArea;
        ClientSize = new Size(UiLayout.DialogWidth(this, catalog == Ciphers ? 540 : 460),
            Math.Min(work.Height * 3 / 4, Font.Height * Math.Clamp(choices.Length + 9, 14, 25)));
        UiLayout.TrackTextMetrics(this, () =>
            MinimumSize = new Size(UiLayout.DialogWidth(this, 320), Math.Min(work.Height, Font.Height * 13)));
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = false;
        ShowInTaskbar = false;

        // Keep a search field, checked list and selection summary visible at all window sizes.
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 3, RowCount = 4
        };
        root.StretchColumns(1);
        root.StretchRow(1);
        var search = new InputTextBox
        {
            Anchor = AnchorStyles.Left | AnchorStyles.Right, AccessibleName = "Search Algorithms"
        };
        var only = new OptionCheckBox { Text = "&Selected Only", AutoSize = true, Anchor = AnchorStyles.Left };
        var list = new OptionList
        {
            Dock = DockStyle.Fill, CheckOnClick = true, IntegralHeight = false, HorizontalScrollbar = true,
            AccessibleName = title
        };
        var status = new Label { AutoSize = true, Anchor = AnchorStyles.Left, UseMnemonic = false };
        var clear = new CommandButton { Text = "&Clear All", AutoSize = true };
        var ok = new CommandButton { Text = "OK", AutoSize = true, DialogResult = DialogResult.OK };
        var buttons = UiLayout.DialogButtons(out var cancel, ok, clear);
        var hints = UiLayout.DialogHints(this);
        root.Controls.Add(hints.FieldLabel("&Find", search,
            "Filter by algorithm name or identifier. Hidden selections are kept."), 0, 0);
        root.Controls.Add(search, 1, 0);
        root.Controls.Add(only, 2, 0);
        root.AddWide(list, 1);
        root.AddWide(status, 2);
        root.AddWide(buttons, 3);
        Controls.Add(root);
        AcceptButton = ok;
        CancelButton = cancel;
        hints.SetHints(
            (only, "Review the selected algorithms."), (list, "Click an algorithm or press Space to toggle it."),
            (clear, "Clear all selections, including any hidden by the search."),
            (ok, "Use these algorithms in the pending policy."), (cancel, "Discard changes to this list."));
        UiTheme.Apply(this);

        // Retain custom entries and surface selections inherited from a different version for review.
        var available = choices.Select(item => item.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var outside = selected.Where(name => !available.Contains(name) && catalog.Find(name) != null).ToHashSet();
        var items = selected.Where(name => !available.Contains(name)).Select(name => new Choice(name,
            outside.Contains(name) ? catalog.Describe(name) + "   (outside this version)" : name + "   (custom)"))
            .Concat(choices.OrderByDescending(item => selected.Contains(item.Name))
                .Select(item => new Choice(item.Name, item.ToString()))).ToArray();
        void Summary()
        {
            clear.Enabled = selected.Count > 0;
            ok.Enabled = selected.Count <= CryptoPolicy.MaximumAlgorithmListEntries;
            var other = selected.Count(outside.Contains);
            status.Text = !ok.Enabled ? $"Choose up to {CryptoPolicy.MaximumAlgorithmListEntries} algorithms." :
                items.Length == 0 ? "No algorithms apply to this TLS version." :
                $"{selected.Count} selected · {list.Items.Count} shown" +
                (other > 0 ? $" · {other} outside this version" : "");
        }

        // Filtering rebuilds only the visible rows. The selection belongs to the entire list.
        var loading = false;
        void Filter()
        {
            loading = true;
            list.BeginUpdate();
            list.Items.Clear();
            var terms = search.Text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var exact = catalog.Find(search.Text.Trim());
            foreach (var item in items)
            {
                var check = selected.Contains(item.Name);
                if (!check && (only.Checked || !available.Contains(item.Name)))
                    continue;
                if (exact?.Name == item.Name ||
                    terms.All(term => item.Label.Contains(term, StringComparison.OrdinalIgnoreCase)))
                    list.Items.Add(item, check);
            }
            list.EndUpdate();
            loading = false;
            Summary();
        }
        list.ItemCheck += (_, e) =>
        {
            if (loading)
                return;
            var name = ((Choice)list.Items[e.Index]).Name;
            if (e.NewValue == CheckState.Checked)
                selected.Add(name);
            else
            {
                selected.Remove(name);
                if (only.Checked || !available.Contains(name))
                    BeginInvoke(Filter);
            }
            Summary();
        };
        search.TextChanged += (_, _) => Filter();
        only.CheckedChanged += (_, _) => Filter();
        clear.Click += (_, _) =>
        {
            selected.Clear();
            Filter();
        };
        Filter();
    }
}

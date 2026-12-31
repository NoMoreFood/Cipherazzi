using static Cipherazzi.UiTests.Program;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Cipherazzi.Data;
using Cipherazzi.Viewer;

namespace Cipherazzi.UiTests;

internal static class LayoutAudit
{
    private sealed record Frame(string Name, int Dpi, float FontPoints, Size ClientSize,
        List<string> Issues, object[] Controls);

    public static int Run(string[] args)
    {
        var output = Path.GetFullPath(args[1]);
        Directory.CreateDirectory(output);
        CollectorStatus.Probe = () => new(CollectorState.Absent);
        var frames = new List<Frame>();
        var settings = new ViewerSettings
        {
            Theme = "Dark",
            AnalyticsMinutes = 0,
            Live = false,
            PersistencePath = Path.Combine(output, "Viewer.config")
        };
        UiTheme.Select(settings.Theme);
        using var window = new MainForm(DatabaseSource.Sqlite(args[0]), settings)
        {
            ShowInTaskbar = false,
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000)
        };
        var exit = 0;
        window.Shown += async (_, _) =>
        {
            try
            {
                var controls = Descendants(window).ToList();
                var grid = controls.OfType<DataGridView>().Single(control => control.Name == "ConnectionsGrid");
                var refresh = controls.OfType<Button>().Single(control => control.Text == "&Refresh");
                var tabs = controls.OfType<TabControl>().Single(tabControl =>
                    tabControl.AccessibleName == "Workspace Views");
                var search = controls.OfType<TextBox>().Single(control => control.PlaceholderText.Length > 0);
                await Until(() => grid.RowCount > 0 && refresh.Enabled);

                // Inspect actual rendered layouts across compact, full, and enlarged-text workspaces.
                foreach (var theme in new[] { "Light", "Dark" })
                {
                    ApplyTheme(window, theme);
                    foreach (var (name, font, size) in new[]
                    {
                        ("compact", 9f, new Size(1000, 650)),
                        ("full", 9f, new Size(1440, 900)),
                        ("text", 12f, new Size(1100, 750))
                    })
                    {
                        window.Font = new Font("Segoe UI", font);
                        window.ClientSize = size;
                        for (var index = 0; index < tabs.TabCount; ++index)
                        {
                            tabs.SelectedIndex = index;
                            await Task.Delay(550);
                            await Until(() => !Descendants(tabs.SelectedTab!).OfType<Label>().Any(control =>
                                control.Text.StartsWith("Aggregating") || control.Text.StartsWith("Loading")));
                            Require(!Descendants(tabs.SelectedTab!).OfType<Label>().Any(control =>
                                control.Text.StartsWith("View Unavailable", StringComparison.OrdinalIgnoreCase)),
                                "A workspace view failed to load.");
                            if (index == 2)
                            {
                                var table = Descendants(tabs.SelectedTab!).OfType<DataGridView>().Single();
                                table.Sort(table.Columns["Count"]!, System.ComponentModel.ListSortDirection.Descending);
                            }
                            Capture(window, $"{theme.ToLowerInvariant()}-{name}-tab-{index}", output, frames);
                            if (index == 6)
                            {
                                var policies = Descendants(tabs.SelectedTab!).OfType<DataGridView>()
                                    .Single(table => table.Name == "PolicyGrid");
                                Require(policies.RowCount == 0 || policies.DisplayedRowCount(false) > 0,
                                    "The policy results cannot display a complete row at this text scale.");
                            }
                            if (index == 4)
                            {
                                // Scroll the actual workspace to prove cohorts and their properties remain usable.
                                var readiness = tabs.SelectedTab!.Controls.OfType<ReadinessView>().Single();
                                var scrolling = Descendants(readiness).OfType<ScrollableControl>()
                                    .FirstOrDefault(control => control.AutoScroll) ?? readiness;
                                var cohorts = Descendants(readiness).OfType<DataGridView>()
                                    .Single(table => table.Name == "ReadinessGrid");
                                var evidenceInspector = Descendants(readiness).OfType<PropertyInspector>().Single();
                                scrolling.ScrollControlIntoView(cohorts);
                                await Task.Delay(30);
                                Require(VisibleRows(cohorts) >= Math.Min(3, cohorts.RowCount),
                                    "The readiness workspace cannot display three complete cohort rows.");
                                Capture(window, $"{theme.ToLowerInvariant()}-{name}-readiness-cohorts", output, frames);
                                scrolling.ScrollControlIntoView(evidenceInspector);
                                await Task.Delay(30);
                                Require(VisibleBounds(evidenceInspector.Grid).Height >=
                                    evidenceInspector.Grid.Font.Height * 3,
                                    "The readiness evidence properties cannot be reached at this text scale.");
                                Capture(window, $"{theme.ToLowerInvariant()}-{name}-readiness-evidence", output, frames);
                                if (name == "text")
                                {
                                    var footer = Descendants(readiness).OfType<Label>()
                                        .Single(label => label.Text.StartsWith("Showing"));
                                    var snapshot = readiness.Snapshot;
                                    refresh.PerformClick();
                                    window.PerformLayout();
                                    var footerBounds = VisibleBounds(footer);
                                    Require(footer.ClientSize.Height > 0 && footerBounds.Height == footer.ClientSize.Height,
                                        $"Readiness status feedback is clipped: {footerBounds.Height}/" +
                                        $"{footer.ClientSize.Height} pixels while evidence is scrolled into view.");
                                    await Until(() => readiness.Snapshot is not null &&
                                        !ReferenceEquals(snapshot, readiness.Snapshot));
                                    Require(VisibleBounds(evidenceInspector.Grid).Height >=
                                        evidenceInspector.Grid.Font.Height * 3,
                                        "Refreshing readiness moved the selected evidence outside the viewport.");
                                    Capture(window, $"{theme.ToLowerInvariant()}-{name}-readiness-refresh", output, frames);
                                }
                                scrolling.AutoScrollPosition = Point.Empty;
                            }
                        }
                    }
                    tabs.SelectedIndex = 0;

                    // Exercise the read-only health dialog from its toolbar command.
                    var expectedDatabase = Path.GetFullPath(args[0]);
                    Require(!controls.OfType<Label>().Any(label => label.Text == expectedDatabase),
                        "The database path should not be displayed in the main workspace.");
                    var show = UiLayout.ShowDialog;
                    try
                    {
                        UiLayout.ShowDialog = (dialog, owner) =>
                        {
                            dialog.StartPosition = FormStartPosition.Manual;
                            dialog.Location = new Point(-20000, -20000);
                            dialog.ShowOwned(window);
                            var healthText = Descendants(dialog).OfType<TextBox>().Single(control =>
                                control.AccessibleName == "Capture Health").Text;
                            Require(healthText.StartsWith($"Database: {expectedDatabase}{Environment.NewLine}",
                                StringComparison.Ordinal), "Capture Health omitted the connected database path.");
                            Capture(dialog, $"{theme.ToLowerInvariant()}-health", output, frames);
                            dialog.Close();
                            return DialogResult.Cancel;
                        };
                        controls.OfType<Button>().Single(button => button.Text == "Capture &Health").PerformClick();
                    }
                    finally { UiLayout.ShowDialog = show; }
                    foreach (var font in new[] { 9f, 12f })
                    {
                        using var options = new SettingsDialog(settings, grid)
                        {
                            Font = new Font("Segoe UI", font),
                            ShowInTaskbar = false,
                            StartPosition = FormStartPosition.Manual,
                            Location = new Point(-20000, -20000)
                        };
                        options.ShowOwned(window);
                        options.Size = options.MinimumSize;
                        await Task.Delay(80);
                        var optionControls = Descendants(options).ToList();
                        var list = optionControls.OfType<CheckedListBox>().Single();
                        var up = optionControls.OfType<Button>().Single(control => control.Text == "Move &Up");
                        var down = optionControls.OfType<Button>().Single(control => control.Text == "Move &Down");
                        Require(!up.Enabled && down.Enabled, "Column movement does not reflect the first item.");
                        list.SelectedIndex = list.Items.Count - 1;
                        Require(up.Enabled && !down.Enabled, "Column movement does not reflect the last item.");
                        list.SelectedIndex = 0;
                        Capture(options, $"{theme.ToLowerInvariant()}-options-{font}", output, frames);
                        var longest = list.Items.Cast<object>().Select((item, index) => (item, index))
                            .MaxBy(value => TextRenderer.MeasureText(value.item.ToString(), list.Font).Width);
                        list.SelectedIndex = longest.index;
                        list.TopIndex = Math.Max(0, longest.index - 2);
                        Capture(options, $"{theme.ToLowerInvariant()}-columns-{font}", output, frames);
                        options.Close();

                        // The view editor uses the same picker with a name field and a shorter command row.
                        var readiness = Descendants(window).OfType<ReadinessView>().Single();
                        var table = Descendants(readiness).OfType<DataGridView>()
                            .Single(t => t.Name == "ReadinessGrid");
                        using var editor = new SettingsDialog(settings, table, readiness.Tables[0], "Evidence Review")
                        {
                            Font = new Font("Segoe UI", font),
                            ShowInTaskbar = false,
                            StartPosition = FormStartPosition.Manual,
                            Location = new Point(-20000, -20000)
                        };
                        editor.ShowOwned(window);
                        editor.Size = editor.MinimumSize;
                        await Task.Delay(80);
                        Capture(editor, $"{theme.ToLowerInvariant()}-view-{font}", output, frames);
                        editor.Close();

                        using var connection = new ConnectionDialog(null)
                        {
                            Font = new Font("Segoe UI", font),
                            ShowInTaskbar = false,
                            StartPosition = FormStartPosition.Manual,
                            Location = new Point(-20000, -20000)
                        };
                        UiTheme.Apply(connection, theme);
                        connection.ShowOwned(window);
                        var provider = Descendants(connection).OfType<ComboBox>().Single();
                        for (var index = 0; index < provider.Items.Count; ++index)
                        {
                            provider.SelectedIndex = index;
                            await Task.Delay(80);
                            Capture(connection, $"{theme.ToLowerInvariant()}-connection-{font}-{index}",
                                output, frames);
                        }
                        var authentication = Descendants(connection).OfType<CheckBox>()
                            .Single(control => control.Text == "&Windows Authentication");
                        provider.SelectedIndex = 1;
                        authentication.Checked = false;
                        await Task.Delay(80);
                        Capture(connection, $"{theme.ToLowerInvariant()}-connection-{font}-sql-login", output, frames);
                        provider.SelectedIndex = 0;
                        var connect = Descendants(connection).OfType<Button>()
                            .Single(control => control.Text == "&Connect");
                        var file = Descendants(connection).OfType<TextBox>()
                            .Single(control => control.AccessibleName == "SQLite Database Path");
                        connect.PerformClick();
                        await Task.Delay(80);
                        Require(file.Enabled && provider.Enabled, "A failed connection left the fields disabled.");
                        Capture(connection, $"{theme.ToLowerInvariant()}-connection-{font}-error", output, frames);

                        // Capture the busy state before the connection completes on the UI thread.
                        file.Text = args[0];
                        connect.PerformClick();
                        Require(!file.Enabled && !provider.Enabled, "Fields are editable while connecting.");
                        Capture(connection, $"{theme.ToLowerInvariant()}-connection-{font}-busy", output, frames);
                        await Until(() => connection.Source is not null || connect.Enabled);
                        connection.Close();

                        // The collector launcher in live capture, replay with HTTP Spy, and a blocked start.
                        using var launcher = new CollectorDialog(CollectorStatus.DefaultJournal,
                            @"C:\Cipherazzi\Cipherazzi.Collector.exe")
                        {
                            Font = new Font("Segoe UI", font),
                            ShowInTaskbar = false,
                            StartPosition = FormStartPosition.Manual,
                            Location = new Point(-20000, -20000)
                        };
                        UiTheme.Apply(launcher, theme);
                        launcher.ShowOwned(window);
                        await Task.Delay(80);
                        var launcherControls = Descendants(launcher).ToList();
                        Capture(launcher, $"{theme.ToLowerInvariant()}-collector-{font}-live", output, frames);
                        var schannel = launcherControls.OfType<CheckBox>().Single(control =>
                            control.Text == "Collect Schannel E&vents");
                        schannel.Checked = true;
                        launcherControls.OfType<CheckBox>().Single(control =>
                            control.Text == "&Endpoint Events Only").Checked = true;
                        Capture(launcher, $"{theme.ToLowerInvariant()}-collector-{font}-endpoint", output, frames);
                        schannel.Checked = false;
                        var decode = launcherControls.OfType<CheckBox>().Single(control =>
                            control.Text == "Decode &Web Traffic (HTTP Spy)");
                        decode.Checked = true;
                        await Task.Delay(80);
                        Capture(launcher, $"{theme.ToLowerInvariant()}-collector-{font}-decode", output, frames);

                        // A short work area must still let the user reach the expanded dialog's actions.
                        var maximum = launcher.MaximumSize;
                        launcher.MaximumSize = new Size(maximum.Width, launcher.Height * 2 / 3);
                        var start = (Button)launcher.AcceptButton!;
                        launcher.ScrollControlIntoView(start);
                        Require(VisibleBounds(start).Height == start.ClientSize.Height,
                            "The expanded collector cannot scroll to Start on a short display.");
                        launcher.AutoScrollPosition = Point.Empty;
                        launcher.MaximumSize = maximum;
                        launcherControls.OfType<ComboBox>().Single(control =>
                            control.AccessibleName == "Collector Mode").SelectedIndex = 1;
                        await Task.Delay(80);
                        Capture(launcher, $"{theme.ToLowerInvariant()}-collector-{font}-replay", output, frames);

                        // Replay must collapse the entire group of decoding options.
                        launcherControls.OfType<CheckBox>().Single(control =>
                            control.Text == "Keep Cookies and C&redentials").Checked = true;
                        decode.Checked = false;
                        await Task.Delay(80);
                        Capture(launcher, $"{theme.ToLowerInvariant()}-collector-{font}-replay-only", output, frames);
                        launcher.Close();

                        // The filter dialog shares the same field, label, and spacing rules.
                        using var filterFont = new Font("Segoe UI", font);
                        var query = new Query("", "", false, PageCursor.Newest);
                        using var filters = new FilterDialog(settings, query,
                            InvestigationTarget.Connections, filterFont)
                        {
                            ShowInTaskbar = false,
                            StartPosition = FormStartPosition.Manual,
                            Location = new Point(-20000, -20000)
                        };
                        UiTheme.Apply(filters, theme);
                        filters.ShowOwned(window);
                        await Task.Delay(80);
                        Capture(filters, $"{theme.ToLowerInvariant()}-filters-{font}", output, frames);
                        var filterControls = Descendants(filters).ToList();
                        filterControls.OfType<Button>().Single(button =>
                            button.Text == "Add &Condition").PerformClick();
                        var conditions = filterControls.OfType<DataGridView>().Single();
                        var cells = conditions.Rows[0].Cells;
                        var textHint = cells["Value"].ToolTipText;
                        cells["Field"].Value = ObservationField.ServerPort;
                        Require(cells["Value"].ToolTipText != textHint, "A numeric field still shows text guidance.");
                        var portHint = cells["Value"].ToolTipText;
                        cells["Comparison"].Value = FilterComparison.Observed;
                        Require(cells["Value"].ReadOnly && cells["Value"].ToolTipText != portHint &&
                            cells["Value"].FormattedValue?.ToString() != EvidenceLabels.NotObserved,
                            "The presence check still asks for a port.");
                        filters.Size = filters.MinimumSize;
                        Capture(filters, $"{theme.ToLowerInvariant()}-conditions-{font}", output, frames);
                        filters.Close();

                        // Check a saved endpoint search, including the optional Delete command.
                        var endpoint = InvestigationTarget.Endpoints;
                        var saved = settings.Copy();
                        saved.SavedSearches = [new("Provider Events", endpoint, query with
                        {
                            Conditions = [new(ObservationField.Provider, FilterComparison.Contains, "Schannel")]
                        })];
                        using var endpoints = new FilterDialog(saved, query, endpoint, filterFont)
                        {
                            StartPosition = FormStartPosition.Manual, Location = new Point(-20000, -20000)
                        };
                        endpoints.ShowOwned(window);
                        Descendants(endpoints).OfType<ComboBox>().Single(control =>
                            control.AccessibleName == "Saved Searches").SelectedIndex = 1;
                        endpoints.Size = endpoints.MinimumSize;
                        Capture(endpoints, $"{theme.ToLowerInvariant()}-endpoints-{font}", output, frames);
                        endpoints.Close();
                    }

                    // Check all tabs before a database is connected.
                    using var disconnected = new MainForm(null, settings)
                    {
                        ShowInTaskbar = false,
                        StartPosition = FormStartPosition.Manual,
                        Location = new Point(-20000, -20000)
                    };
                    disconnected.ShowOwned(window);
                    disconnected.ClientSize = new Size(1000, 650);
                    await Task.Delay(80);
                    var disconnectedControls = Descendants(disconnected).ToList();
                    var searchBox = disconnectedControls.OfType<TextBox>()
                        .Single(control => control.AccessibleName == search.AccessibleName);
                    Require(!searchBox.Enabled && !disconnectedControls.OfType<ComboBox>()
                        .Single(control => control.AccessibleName == "Observed Protocol").Enabled &&
                        !disconnectedControls.OfType<Button>().Single(control => control.Text == "&Refresh").Enabled &&
                        !disconnectedControls.OfType<CheckBox>().Single(control => control.Text == "&Live").Enabled,
                        "Disconnected startup offers database actions.");
                    var inspector = disconnectedControls.OfType<PropertyInspector>().First();
                    inspector.Grid.ContextMenuStrip!.Show(inspector.Grid, new Point(5, 5));
                    Require(!inspector.Grid.ContextMenuStrip.Visible, "An empty inspector offers clipboard actions.");
                    var workspace = disconnectedControls.OfType<TabControl>().Single(control =>
                        control.AccessibleName == "Workspace Views");
                    for (var index = 0; index < workspace.TabCount; ++index)
                    {
                        workspace.SelectedIndex = index;
                        Capture(disconnected, $"{theme.ToLowerInvariant()}-disconnected-tab-{index}", output, frames);
                    }
                    disconnected.Close();
                }

                // Check the empty state after a search returns no results.
                tabs.SelectedIndex = 0;
                window.Font = new Font("Segoe UI", 9);
                window.ClientSize = new Size(1000, 650);
                refresh.Select();
                var hintStart = TextStart(search);
                search.Text = "SNI-no-match-layout-audit";
                var valueStart = TextStart(search);
                Require(hintStart >= 0 && valueStart >= 0 && Math.Abs(hintStart - valueStart) <= 1,
                    $"Search placeholder starts at {hintStart}, typed text at {valueStart}.");
                await Until(() => grid.RowCount == 0 && refresh.Enabled);
                await Task.Delay(400);
                Capture(window, "empty-filter", output, frames);
                if (frames.Any(frame => frame.Issues.Count > 0))
                    exit = 1;
            }
            catch (Exception error)
            {
                exit = 1;
                File.WriteAllText(Path.Combine(output, "failure.txt"), error.ToString());
            }
            finally
            {
                File.WriteAllText(Path.Combine(output, "layout.json"), JsonSerializer.Serialize(new
                {
                    frames = frames.Count,
                    issues = frames.Sum(frame => frame.Issues.Count),
                    layouts = frames
                }, new JsonSerializerOptions { WriteIndented = true }));
                window.Close();
            }
        };
        Application.Run(window);
        return exit;
    }

    internal static void ApplyTheme(MainForm window, string theme)
    {
        // Use the visible options workflow so handle recreation and native dark-mode rendering are exercised.
        using var automation = new System.Windows.Forms.Timer { Interval = 20 };
        automation.Tick += (_, _) =>
        {
            var dialog = Application.OpenForms.OfType<SettingsDialog>().FirstOrDefault();
            if (dialog is null)
                return;
            automation.Stop();
            var controls = Descendants(dialog).ToList();
            controls.OfType<ComboBox>().Single().SelectedItem = theme;
            controls.OfType<CheckBox>().Single(control => control.Text == "&Save as User Defaults").Checked = false;
            controls.OfType<Button>().Single(control => control.Text == "&Apply").PerformClick();
        };
        automation.Start();
        Descendants(window).OfType<Button>().Single(control => control.Text == "&Options…").PerformClick();
        Require(UiTheme.Dark == (theme == "Dark" && !SystemInformation.HighContrast),
            "The options dialog did not apply the requested theme.");
    }

    private static void Capture(Form form, string name, string output, List<Frame> frames)
    {
        form.PerformLayout();
        var controls = Descendants(form).Where(control => control.Visible && control is not Form).ToList();
        var issues = new List<string>();

        // Check visible access keys and native keyboard navigation through the dialog's action row.
        var keys = new HashSet<char>();
        foreach (var control in controls.Where(control => control.Enabled &&
            (control is ButtonBase button && button.UseMnemonic || control is Label label && label.UseMnemonic)))
        {
            var index = control.Text.IndexOf('&');
            if (index >= 0 && index < control.Text.Length - 1 &&
                !keys.Add(char.ToUpperInvariant(control.Text[index + 1])))
                issues.Add($"Duplicate access key: {control.Text}");
        }
        var actions = controls.OfType<TableLayoutPanel>().SingleOrDefault(panel => panel.Controls.OfType<Button>()
            .Any(button => button.DialogResult == DialogResult.Cancel));
        if (actions is not null)
        {
            var ordered = actions.Controls.OfType<Button>().Where(button => button.Visible && button.Enabled)
                .OrderBy(button => button.Left).ToArray();
            for (var index = 0; index < ordered.Length - 1; ++index)
            {
                ordered[index].Select();
                if (!actions.SelectNextControl(ordered[index], true, true, false, false) ||
                    actions.GetContainerControl()?.ActiveControl != ordered[index + 1])
                    issues.Add("Dialog actions are not navigable from left to right.");
            }
        }

        // Check guidance in each visible dialog state, including controls that cannot take focus.
        foreach (var control in controls)
        {
            var option = control is ChoiceBox or CheckBox or NumericUpDown or InputTextBox;
            if (form is not MainForm)
                option |= control is ButtonBase or ComboBox or DateTimePicker or ListBox or DataGridView ||
                    control is TextBoxBase && control.Parent is not NumericUpDown ||
                    control is Label { UseMnemonic: true } && control.Text.Contains('&');
            if (option && string.IsNullOrWhiteSpace(control.AccessibleDescription))
                issues.Add($"Missing option guidance: {control.AccessibleName ?? control.Text}");
        }
        foreach (var table in controls.OfType<DataGridView>().Where(grid => grid.Name == "FieldConditions"))
            if (table.Columns.Cast<DataGridViewColumn>().Any(column => column.ToolTipText.Length == 0) ||
                table.Rows.Cast<DataGridViewRow>().Any(row =>
                    row.Cells.Cast<DataGridViewCell>().Any(cell => cell.ToolTipText.Length == 0)))
                issues.Add("A filter heading or condition has no tooltip.");

        // Check input bounds, complete command labels, and label/input alignment at each actual text scale.
        foreach (var control in controls.Where(control => control is Button or TextBox or ComboBox or CheckBox or
            NumericUpDown or DateTimePicker || control is Label &&
            control.Parent is TableLayoutPanel or FlowLayoutPanel))
        {
            var bounds = form.RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
            var reachable = form.ClientRectangle.Contains(bounds);
            for (var parent = control.Parent; !reachable && parent is not null; parent = parent.Parent)
                if (parent is ScrollableControl { AutoScroll: true } scrolling)
                    reachable = scrolling.DisplayRectangle.Contains(scrolling.RectangleToClient(
                        control.RectangleToScreen(control.ClientRectangle)));
            if (!reachable || !control.Parent!.ClientRectangle.Contains(control.Bounds))
                issues.Add($"Clipped {control.GetType().Name}: {control.Text}");
            if (control is Button && control.ClientSize.Width < TextRenderer.MeasureText(control.Text, control.Font,
                Size.Empty, TextFormatFlags.SingleLine).Width + control.Padding.Horizontal + 4)
                issues.Add($"Command label too narrow: {control.Text}");
            if (control is CommandButton { Enabled: true, Text.Length: > 0 } button)
            {
                // Check painted text through startup and theme changes, including cached native button renderers.
                using var buttonImage = new Bitmap(button.Width, button.Height);
                button.DrawToBitmap(buttonImage, button.ClientRectangle);
                var ink = button.ForeColor.ToArgb();
                var visible = false;
                for (var y = 3; y < buttonImage.Height - 3 && !visible; ++y)
                    for (var x = 3; x < buttonImage.Width - 3 && !visible; ++x)
                        visible = buttonImage.GetPixel(x, y).ToArgb() == ink;
                if (!visible)
                    issues.Add($"Command label does not use its theme color: {button.Text}");
            }
            if (control is ComboBox combo && combo.Items.Count > 0 && combo.ClientSize.Width <
                combo.Items.Cast<object>().Max(item =>
                    TextRenderer.MeasureText(combo.GetItemText(item), combo.Font).Width) +
                    SystemInformation.VerticalScrollBarWidth + 6)
                issues.Add($"Choice label too narrow: {combo.AccessibleName ?? combo.Text}");
            if (control is Label label && !label.AutoEllipsis && label.PreferredHeight > label.ClientSize.Height)
                issues.Add($"Label height too small: {label.Text}");
        }
        foreach (var table in controls.OfType<TableLayoutPanel>())
        {
            var children = table.Controls.Cast<Control>().Where(control => control.Visible).ToList();
            foreach (var label in children.OfType<Label>().Where(label => label.Text.Length > 0 &&
                table.GetColumnSpan(label) == 1))
            {
                var input = children.FirstOrDefault(control => table.GetRow(control) == table.GetRow(label) &&
                    table.GetColumn(control) == table.GetColumn(label) + 1 &&
                    control is TextBox or ComboBox or NumericUpDown or DateTimePicker);
                if (input is not null && Math.Abs(label.Top + label.Height / 2 - input.Top - input.Height / 2) > 3)
                    issues.Add($"Label/input vertical alignment: {label.Text}");
            }
        }

        // Text must not touch the border of its edit control.
        foreach (var edit in controls.OfType<TextBoxBase>())
        {
            var margins = (long)SendMessage(edit.Handle, 0xD4, 0, 0);
            if ((margins & 0xFFFF) < 2 || (margins >> 16 & 0xFFFF) < 2)
                issues.Add($"Text box has no inner padding: {edit.AccessibleName ?? edit.Name}");
        }
        frames.Add(new(name, form.DeviceDpi, form.Font.SizeInPoints, form.ClientSize, issues,
            controls.Where(control => control is Button or Label or TextBox or ComboBox or NumericUpDown or CheckBox)
                .Select(control => (object)new
                {
                    type = control.GetType().Name,
                    control.Name,
                    control.Text,
                    control.AccessibleName,
                    control.TabIndex,
                    control.TabStop,
                    control.Bounds,
                    preferred = control.PreferredSize,
                    font_points = control.Font.SizeInPoints,
                    control.DeviceDpi
                }).ToArray()));
        using var bitmap = new Bitmap(form.Width, form.Height);
        form.DrawToBitmap(bitmap, new Rectangle(0, 0, bitmap.Width, bitmap.Height));
        bitmap.Save(Path.Combine(output, name + ".png"), System.Drawing.Imaging.ImageFormat.Png);

        // Disabled and selected controls can ignore ForeColor. Measure their rendered text separately
        // from borders, focus rectangles and check marks.
        var minimum = UiTheme.Dark ? 6 : 4.5;
        foreach (var control in controls.Where(control =>
            UiTheme.Dark && control is CheckedListBox { SelectedIndex: >= 0 } ||
            control is Label or CheckBox or RadioButton or CommandButton { Enabled: false } &&
            !string.IsNullOrWhiteSpace(control.Text)))
        {
            var area = control.ClientRectangle;
            if (control is CheckedListBox list)
            {
                area.Intersect(list.GetItemRectangle(list.SelectedIndex));
                area.Inflate(-3, -3);
            }
            if (control is CheckBox or RadioButton or CheckedListBox)
                area = Rectangle.FromLTRB(20 * control.DeviceDpi / UiTheme.DefaultDpi,
                    area.Top, area.Right, area.Bottom);
            else if (control is Button)
                area.Inflate(-3, -3);
            if (area.Width <= 0 || area.Height <= 0)
                continue;

            using var image = new Bitmap(control.Width, control.Height);
            control.DrawToBitmap(image, control.ClientRectangle);
            if (control is OptionCheckBox { Enabled: false } &&
                image.GetPixel(control.Width / 2, 0).ToArgb() != control.BackColor.ToArgb())
                issues.Add($"Disabled option did not paint its background: {control.Text}");
            if (UiTheme.Dark && control is CheckBox { Enabled: false })
            {
                // Sample the upper-left interior of the box, clear of the border and check mark.
                var inset = 3 * control.DeviceDpi / UiTheme.DefaultDpi;
                if (image.GetPixel(inset, control.Height / 2 - inset).GetBrightness() > 0.5f)
                    issues.Add($"Light disabled checkbox in dark mode: {control.Text}");
            }

            var background = image.GetPixel(area.Left, area.Top);
            var ratio = 1d;
            for (var y = area.Top; y < area.Bottom && ratio < minimum; ++y)
                for (var x = area.Left; x < area.Right && ratio < minimum; ++x)
                {
                    var pixel = image.GetPixel(x, y);
                    if (pixel != background)
                        ratio = Math.Max(ratio, Contrast(pixel, background));
                }
            if (ratio < minimum)
                issues.Add($"Low-contrast label ({ratio:0.0}:1): {control.Text}");
        }
    }

    private static int TextStart(TextBox edit)
    {
        // Compare the first visible stroke of the same letter, ignoring the border and antialiasing.
        using var image = new Bitmap(edit.Width, edit.Height);
        edit.DrawToBitmap(image, new Rectangle(Point.Empty, edit.Size));
        var border = (edit.Width - edit.ClientSize.Width) / 2;
        var background = image.GetPixel(border, border);
        for (var x = border; x < image.Width - border; ++x)
            for (var y = border; y < image.Height - border; ++y)
                if (Contrast(image.GetPixel(x, y), background) > 1.5)
                    return x - border;
        return -1;
    }

    private static double Contrast(Color first, Color second)
    {
        static double Luminance(Color color)
        {
            static double Linear(byte value) => value / 255.0 is var scaled && scaled <= 0.03928 ?
                scaled / 12.92 : Math.Pow((scaled + 0.055) / 1.055, 2.4);
            return 0.2126 * Linear(color.R) + 0.7152 * Linear(color.G) + 0.0722 * Linear(color.B);
        }
        var (lighter, darker) = (Luminance(first), Luminance(second));
        if (lighter < darker)
            (lighter, darker) = (darker, lighter);
        return (lighter + 0.05) / (darker + 0.05);
    }

    [DllImport("user32.dll")]
    private static extern nint SendMessage(nint window, int message, nint wparam, nint lparam);

    private static Rectangle VisibleBounds(Control control)
    {
        var visible = control.RectangleToScreen(control.ClientRectangle);
        for (var parent = control.Parent; parent is not null; parent = parent.Parent)
            visible = Rectangle.Intersect(visible, parent.RectangleToScreen(parent.ClientRectangle));
        return visible;
    }

    private static int VisibleRows(DataGridView grid)
    {
        var bounds = VisibleBounds(grid);
        return Enumerable.Range(0, grid.RowCount).Count(index =>
        {
            var row = grid.GetRowDisplayRectangle(index, false);
            var clipped = grid.GetRowDisplayRectangle(index, true);
            var visible = Rectangle.Intersect(bounds, grid.RectangleToScreen(row));
            return row.Height > 0 && clipped.Height == row.Height && visible.Height == row.Height && visible.Width > 0;
        });
    }

}

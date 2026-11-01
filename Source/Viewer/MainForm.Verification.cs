namespace Cipherazzi.Viewer;

internal sealed partial class MainForm
{
    public int ExitCode { get; private set; }

    internal static MainForm ForVerification(DatabaseSource? source, ViewerSettings settings, string path) =>
        new(source, settings, window => window.VerifyUiAsync(path))
        {
            ShowInTaskbar = false,
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000)
        };

    private async Task VerifyUiAsync(string imagePath)
    {
        try
        {
            void SaveLayout(string path)
            {
                ExportFile.CheckTarget(path, source);
                PerformLayout();
                foreach (var control in new Control[]
                {
                    search, protocol, incomplete, live, refresh, previous, next, pageLabel,
                    databaseLabel, status, grid, details
                })
                {
                    var bounds = RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
                    if (!ClientRectangle.Contains(bounds))
                        throw new InvalidOperationException($"The {control.GetType().Name} layout exceeds the window.");
                }
                using var bitmap = new Bitmap(Width, Height);
                DrawToBitmap(bitmap, new Rectangle(0, 0, Width, Height));
                bitmap.Save(path, System.Drawing.Imaging.ImageFormat.Png);
            }
            void ResizeWithinDesktop(Size desired)
            {
                var desktop = Screen.FromControl(this).WorkingArea;
                ClientSize = new Size(Math.Min(desired.Width, desktop.Width - Width + ClientSize.Width),
                    Math.Min(desired.Height, desktop.Height - Height + ClientSize.Height));
            }
            if (rows.Count == 0)
                throw new InvalidOperationException("The UI verification database must contain observations.");
            if (next.Enabled)
            {
                var firstPage = rows.Select(row => row.Id).ToHashSet();
                next.PerformClick();
                for (var attempt = 0; loading && attempt < 200; ++attempt)
                    await Task.Delay(25);
                if (loading || pages.Page != 1 || rows.Count == 0 || rows.Any(row => firstPage.Contains(row.Id)))
                    throw new InvalidOperationException("Older-page navigation failed.");
                previous.PerformClick();
                for (var attempt = 0; loading && attempt < 200; ++attempt)
                    await Task.Delay(25);
                if (loading || pages.Page != 0 || !rows.Select(row => row.Id).ToHashSet().SetEquals(firstPage))
                    throw new InvalidOperationException("Newer-page navigation failed.");
            }

            // Exercise layout and an actual filtered database refresh before rendering the form.
            search.Text = "no-match-cipherazzi-ui-test";
            debounce.Stop();
            await RefreshAsync(clear: true);
            if (rows.Count != 0)
                throw new InvalidOperationException("Search did not clear the displayed observations.");
            search.Clear();
            debounce.Stop();
            await RefreshAsync(clear: true);
            var certificateRow = rows.FindIndex(row => row.Certificates.Length != 0);
            if (certificateRow >= 0)
            {
                grid.CurrentCell = grid.Rows[certificateRow].Cells[grid.Columns.Cast<DataGridViewColumn>()
                    .First(column => column.Visible).Index];
                for (var attempt = 0; certificateProperties.Count == 0 && attempt < 200; ++attempt)
                    await Task.Delay(25);
                if (certificateProperties.Count == 0)
                    throw new InvalidOperationException("The selected certificate properties were not loaded.");
            }
            SaveLayout(imagePath);
            File.WriteAllText(imagePath + ".txt", $"Rows: {rows.Count}\n{status.Text}\n{details.Summary}");
            ResizeWithinDesktop(new Size(1000, 650));
            await RefreshAsync();
            SaveLayout(imagePath + ".compact.png");
            Font = new Font("Segoe UI", 12);
            ResizeWithinDesktop(new Size(1600, 1050));
            await RefreshAsync();
            SaveLayout(imagePath + ".text.png");
            Font = new Font("Segoe UI", 9);
            settings.Theme = "Dark";
            ApplyTheme();
            SaveLayout(imagePath + ".dark.png");
            foreach (var index in new[] { 1, 2, 3 })
            {
                tabs.SelectedIndex = index;
                await RefreshActiveViewAsync(true);
                using var bitmap = new Bitmap(Width, Height);
                DrawToBitmap(bitmap, new Rectangle(0, 0, Width, Height));
                ExportFile.CheckTarget(imagePath + $".tab-{index}.png", source);
                bitmap.Save(imagePath + $".tab-{index}.png", System.Drawing.Imaging.ImageFormat.Png);
            }
        }
        catch (Exception error)
        {
            ExitCode = 1;
            File.WriteAllText(imagePath + ".txt", error.ToString());
        }
        finally { Close(); }
    }
}

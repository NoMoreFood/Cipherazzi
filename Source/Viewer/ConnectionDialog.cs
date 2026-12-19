using Microsoft.Data.SqlClient;
using Npgsql;

namespace Cipherazzi.Viewer;

internal sealed class ConnectionDialog : Form
{
    private const int DefaultPostgreSqlPort = 5432;
    private const int MaximumPort = 65535;
    private const int RemoteConnectTimeoutSeconds = DatabaseSource.RemoteShortTimeoutSeconds;

    private readonly ChoiceBox provider = new() { AutoSize = true };
    private readonly InputTextBox file = new();
    private readonly InputTextBox server = new() { Text = "localhost" };
    private readonly InputTextBox database = new() { Text = "cipherazzi" };
    private readonly InputTextBox user = new();
    private readonly InputTextBox password = new() { UseSystemPasswordChar = true };
    private readonly NumericUpDown port = new()
        { Minimum = 1, Maximum = MaximumPort, Value = DefaultPostgreSqlPort, AutoSize = true };
    private readonly CheckBox integrated = new() { Text = "&Windows Authentication", Checked = true, AutoSize = true };
    private readonly CheckBox encryption = new()
    {
        Text = "Require &Encrypted Connection",
        Checked = true,
        AutoSize = true
    };
    private readonly CheckBox trust = new() { Text = "&Trust Server Certificate", AutoSize = true };
    private readonly Label message = new() { AutoSize = true, UseMnemonic = false };
    private readonly CommandButton connect = new() { Text = "&Connect", AutoSize = true };
    private readonly CommandButton load = new() { Text = "&Load Connection…", AutoSize = true };
    private readonly CommandButton save = new() { Text = "Sa&ve Connection…", AutoSize = true };
    private readonly TableLayoutPanel fields;
    private readonly CancellationTokenSource cancellation = new();
    private DatabaseSource? loaded;
    public DatabaseSource? Source { get; private set; }

    public ConnectionDialog(DatabaseSource? current)
    {
        Text = "Database Connection";
        UiLayout.ConfigureDialog(this, 580);
        var hints = UiLayout.DialogHints(this);
        fields = UiLayout.DialogFields(12);
        fields.Dock = DockStyle.Top;
        provider.Items.AddRange(["SQLite", "SQL Server", "PostgreSQL"]);
        provider.AutoFitItems();
        fields.AddField("&Provider", provider, 0, hints,
            "Choose SQLite for a local journal or SQL Server or PostgreSQL for replicated observations.");
        provider.Anchor = AnchorStyles.Left;
        file.AccessibleName = "SQLite Database Path";
        var fileRow = UiLayout.FilePicker(this, file, hints,
            "Select an existing journal file (.db, .sqlite or .sqlite3).", () => new OpenFileDialog
        {
            Title = "Open Cipherazzi Database",
            Filter = UiLayout.DatabaseFilter,
            CheckFileExists = true
        }, "&Browse…");
        fields.AddField("&File", file, 1, hints,
            "Open an existing SQLite journal for reading. You can view it while collection runs.", fileRow);

        // Keep the optional PostgreSQL port with its server.
        var host = new TableLayoutPanel { AutoSize = true, ColumnCount = 3 };
        host.StretchColumns(0);
        server.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        server.Margin = Padding.Empty;
        host.Controls.Add(server, 0, 0);
        var portLabel = hints.FieldLabel("P&ort", port, "TCP port for PostgreSQL. The default is 5432.");
        portLabel.Margin = new Padding(12, 0, 8, 0);
        host.Controls.Add(portLabel, 1, 0);
        port.Anchor = AnchorStyles.Left;
        port.Margin = Padding.Empty;
        host.Controls.Add(port, 2, 0);
        fields.AddField("&Server", server, 2, hints,
            @"Enter a host name or address. SQL Server also accepts a named instance such as server\instance.", host);
        fields.AddField("&Database", database, 3, hints,
            "Enter the name of the database that contains the replicated Cipherazzi observations.");

        // Show authentication and transport settings only for server connections.
        fields.AddWide(UiLayout.Heading(this, "Authentication"), 4);
        integrated.Anchor = AnchorStyles.Left;
        integrated.Margin = new Padding(0, 3, 0, 3);
        fields.AddWide(integrated, 5);
        fields.AddField("&User Name", user, 6, hints, "Enter the database login for this server.");
        fields.AddField("P&assword", password, 7, hints,
            "Enter the password for the database login. Save Connection includes it in the encrypted file.");
        fields.AddWide(UiLayout.Heading(this, "Connection Security"), 8);
        var security = new FlowLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, Margin = Padding.Empty,
            FlowDirection = FlowDirection.TopDown, WrapContents = false
        };
        encryption.Margin = new Padding(0, 3, 0, 3);
        trust.Margin = new Padding(18, 3, 0, 3);
        security.Controls.AddRange([encryption, trust]);
        fields.AddWide(security, 9);
        message.Margin = new Padding(0, 8, 0, 4);
        message.Text = "Connect opens an existing database. Collection runs separately.";
        fields.AddWide(message, 10);
        var buttons = UiLayout.DialogButtons(out var cancel, connect, load, save);
        fields.AddWide(buttons, 11);
        Controls.Add(fields);
        AcceptButton = connect;
        CancelButton = cancel;
        hints.SetHints(
            (integrated, "Use your current Windows account for SQL Server. Clear to enter a database login instead."),
            (encryption, "Require encryption in transit. Clearing this makes encryption optional for SQL Server " +
                "and disables it for PostgreSQL."),
            (trust, "Skip the server certificate check. The connection stays encrypted, but the server's identity " +
                "is no longer verified. Leave this off to verify the server."),
            (connect, "Check the connection and open the database in the viewer. This does not start collection."),
            (load, "Fill in the fields from a protected connection file saved under your Windows account. " +
                "Choose Connect to open it."),
            (save, "Save the server settings, including any password, encrypted for your Windows account " +
                "on this computer. This does not test the connection."),
            (cancel, "Cancel any connection attempt and keep the current database open."));

        // Keep irrelevant authentication controls out of the tab order and the visible form.
        void UpdateFields()
        {
            var sqlite = provider.SelectedIndex == 0;
            var sqlServer = provider.SelectedIndex == 1;
            fields.SuspendLayout();
            foreach (Control control in fields.Controls)
                control.Visible = fields.GetRow(control) switch
                {
                    1 => sqlite,
                    5 => sqlServer,
                    6 or 7 => !sqlite && !(sqlServer && integrated.Checked),
                    2 or 3 or 4 or 8 or 9 => !sqlite,
                    _ => true
                };
            portLabel.Visible = port.Visible = provider.SelectedIndex == 2;
            trust.Visible = encryption.Checked;
            save.Visible = !sqlite;
            fields.ResumeLayout();
        }
        provider.SelectedIndexChanged += (_, _) => UpdateFields();
        integrated.CheckedChanged += (_, _) => UpdateFields();
        encryption.CheckedChanged += (_, _) => UpdateFields();
        void Populate(DatabaseSource? source)
        {
            password.Clear();
            provider.SelectedIndex = source is null ? 0 : (int)source.Provider;
            if (source?.Provider == DatabaseProvider.Sqlite)
                file.Text = source.FilePath;
            else if (source?.Provider == DatabaseProvider.SqlServer)
            {
                var value = new SqlConnectionStringBuilder(source.ConnectionString);
                server.Text = value.DataSource;
                database.Text = value.InitialCatalog;
                integrated.Checked = value.IntegratedSecurity;
                user.Text = value.UserID;
                password.Text = value.Password;
                encryption.Checked = value.Encrypt != SqlConnectionEncryptOption.Optional;
                trust.Checked = value.TrustServerCertificate;
            }
            else if (source?.Provider == DatabaseProvider.PostgreSql)
            {
                var value = new NpgsqlConnectionStringBuilder(source.ConnectionString);
                server.Text = value.Host;
                database.Text = value.Database;
                port.Value = value.Port;
                user.Text = value.Username;
                password.Text = value.Password;
                encryption.Checked = value.SslMode != SslMode.Disable;
                trust.Checked = value.SslMode is SslMode.Require or SslMode.Prefer;
            }
            loaded = source;
        }
        Populate(current);
        load.Click += (_, _) =>
        {
            using var picker = new OpenFileDialog
            {
                Title = "Load Protected Connection",
                Filter = "Protected Connections|*.credential|All Files|*.*"
            };
            if (picker.ShowDialog(this) != DialogResult.OK)
                return;
            try
            {
                Populate(ConnectionCredentials.Load(picker.FileName));
                message.ForeColor = UiTheme.Foreground;
                message.Text = "Protected connection loaded. Choose Connect to open the database.";
            }
            catch (Exception error)
            {
                message.ForeColor = UiTheme.Error;
                message.Text = error.Message;
            }
        };
        save.Click += (_, _) =>
        {
            using var picker = new SaveFileDialog
            {
                Title = "Save Protected Connection",
                Filter = "Protected Connections|*.credential",
                DefaultExt = "credential",
                AddExtension = true
            };
            if (picker.ShowDialog(this) != DialogResult.OK)
                return;
            try
            {
                ConnectionCredentials.Save(picker.FileName, BuildSource());
                message.ForeColor = UiTheme.Foreground;
                message.Text = "Connection saved encrypted for your Windows account on this computer.";
            }
            catch (Exception)
            {
                message.ForeColor = UiTheme.Error;
                message.Text = "Could not save the protected connection. Check the connection details and file path.";
            }
        };

        // Leave the field labels and Cancel available while opening a database.
        void SetEditingEnabled(bool enabled)
        {
            connect.Enabled = load.Enabled = save.Enabled = enabled;
            foreach (Control control in fields.Controls)
                if (fields.GetColumn(control) == 1 || control == integrated || control == security)
                    control.Enabled = enabled;
        }
        connect.Click += async (_, _) =>
        {
            SetEditingEnabled(false);
            message.ForeColor = UiTheme.Foreground;
            message.Text = "Connecting…";
            try
            {
                var selected = BuildSource();
                await Task.Run(() => Database.Read(selected, new Query("", "", false, PageCursor.Newest),
                    cancellation.Token), cancellation.Token);
                if (IsDisposed)
                    return;
                Source = selected;
                DialogResult = DialogResult.OK;
            }
            catch (Exception error)
            {
                if (IsDisposed || cancellation.IsCancellationRequested)
                    return;
                message.ForeColor = UiTheme.Error;
                message.Text = error.Message;
                SetEditingEnabled(true);
                UpdateFields();
            }
        };
        FormClosing += (_, _) =>
        {
            password.Clear();
            cancellation.Cancel();
        };
        void UpdateTextMetrics()
        {
            message.MaximumSize = new Size(MinimumSize.Width - LogicalToDeviceUnits(48), 0);
            port.Width = TextRenderer.MeasureText("65535", Font).Width +
                SystemInformation.VerticalScrollBarWidth + 8 * DeviceDpi / UiTheme.DefaultDpi;
            fields.PerformLayout();
        }
        UiLayout.TrackTextMetrics(this, UpdateTextMetrics);
        UpdateFields();
    }

    private DatabaseSource BuildSource()
    {
        if (provider.SelectedIndex == 0)
        {
            if (!File.Exists(file.Text))
                throw new ArgumentException("An existing SQLite capture journal is required.");
            return DatabaseSource.Sqlite(file.Text);
        }
        if (string.IsNullOrWhiteSpace(server.Text) || string.IsNullOrWhiteSpace(database.Text))
            throw new ArgumentException("Enter a server and database name.");

        // Retain options without editor controls, and change security modes only after an explicit checkbox edit.
        var original = loaded?.Provider == (DatabaseProvider)provider.SelectedIndex ? loaded.ConnectionString : null;
        if (provider.SelectedIndex == 1)
        {
            var builder = new SqlConnectionStringBuilder(original ?? "");
            if (original is null)
            {
                builder.ConnectTimeout = RemoteConnectTimeoutSeconds;
                builder.ApplicationName = "Cipherazzi Viewer";
            }
            builder.DataSource = server.Text.Trim();
            builder.InitialCatalog = database.Text.Trim();
            if (builder.IntegratedSecurity != integrated.Checked)
            {
                builder.Remove("Authentication");
                if (integrated.Checked)
                {
                    builder.Remove("User ID");
                    builder.Remove("Password");
                }
            }
            builder.IntegratedSecurity = integrated.Checked;
            if (original is null || encryption.Checked != (builder.Encrypt != SqlConnectionEncryptOption.Optional) ||
                trust.Checked != builder.TrustServerCertificate)
            {
                builder.Encrypt = encryption.Checked ? SqlConnectionEncryptOption.Mandatory :
                    SqlConnectionEncryptOption.Optional;
                builder.TrustServerCertificate = encryption.Checked && trust.Checked;
            }
            if (!integrated.Checked)
            {
                if (user.Text != builder.UserID) builder.UserID = user.Text;
                if (password.Text != builder.Password) builder.Password = password.Text;
            }
            return new DatabaseSource(DatabaseProvider.SqlServer, builder.ToString());
        }
        var postgres = new NpgsqlConnectionStringBuilder(original ?? "");
        if (original is null)
        {
            postgres.Timeout = RemoteConnectTimeoutSeconds;
            postgres.ApplicationName = "Cipherazzi Viewer";
        }
        postgres.Host = server.Text.Trim();
        postgres.Port = (int)port.Value;
        postgres.Database = database.Text.Trim();
        if (user.Text != (postgres.Username ?? "")) postgres.Username = user.Text;
        if (password.Text != (postgres.Password ?? "")) postgres.Password = password.Text;
        if (original is null || encryption.Checked != (postgres.SslMode != SslMode.Disable) ||
            trust.Checked != (postgres.SslMode is SslMode.Require or SslMode.Prefer))
            postgres.SslMode = !encryption.Checked ? SslMode.Disable :
                trust.Checked ? SslMode.Require : SslMode.VerifyFull;
        return new DatabaseSource(DatabaseProvider.PostgreSql, postgres.ToString());
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            cancellation.Dispose();
        base.Dispose(disposing);
    }
}

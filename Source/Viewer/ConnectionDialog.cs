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
    private readonly Label message = new() { AutoSize = true, MaximumSize = new Size(550, 0), UseMnemonic = false };
    private readonly CommandButton connect = new() { Text = "&Connect", AutoSize = true };
    private readonly CommandButton load = new() { Text = "&Load Connection…", AutoSize = true };
    private readonly CommandButton save = new() { Text = "Sa&ve Connection…", AutoSize = true };
    private readonly ToolTip hints = new() { AutoPopDelay = UiTheme.ToolTipAutoPopDelayMs };
    private readonly TableLayoutPanel fields;
    private readonly CancellationTokenSource cancellation = new();
    private DatabaseSource? loaded;
    public DatabaseSource? Source { get; private set; }

    public ConnectionDialog(DatabaseSource? current)
    {
        Text = "Database Connection";
        UiLayout.ConfigureDialog(this, 580);
        fields = UiLayout.DialogFields(11);
        provider.Items.AddRange(["SQLite", "SQL Server", "PostgreSQL"]);
        fields.AddField("&Provider", provider, 0);
        file.AccessibleName = "SQLite Database Path";
        var browse = new CommandButton { Text = "&Browse…" };
        var fileRow = UiLayout.FilePicker(this, file, () => new OpenFileDialog
        {
            Title = "Open Cipherazzi Database",
            Filter = UiLayout.DatabaseFilter,
            CheckFileExists = true
        }, browse);
        fields.AddField("&File", fileRow, 1);
        fields.AddField("&Server", server, 2);
        fields.AddField("P&ort", port, 3);
        fields.AddField("&Database", database, 4);
        fields.AddField("", integrated, 5);
        fields.AddField("&User Name", user, 6);
        fields.AddField("P&assword", password, 7);
        integrated.Margin = new Padding(0, 3, 0, 3);
        encryption.Margin = trust.Margin = new Padding(0, 3, 0, 3);
        var security = new FlowLayoutPanel
        {
            AutoSize = true,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false
        };
        security.Controls.Add(encryption);
        security.Controls.Add(trust);
        fields.AddField("", security, 8);
        fields.Controls.Add(message, 0, 9);
        fields.SetColumnSpan(message, 2);
        message.Margin = new Padding(0, 8, 0, 8);
        message.Text = "View an existing capture journal or replicated server database. " +
            "Start the collector separately from an elevated console or as the Cipherazzi Windows service. " +
            "Saved connections are encrypted for your Windows account.";
        var buttons = UiLayout.DialogButtons(out var cancel, load, save, connect);
        fields.Controls.Add(buttons, 0, 10);
        fields.SetColumnSpan(buttons, 2);
        Controls.Add(fields);
        AcceptButton = connect;
        CancelButton = cancel;

        // Guide database selection and distinguish opening observations from starting collection.
        hints.SetHints(
            (provider, "Choose SQLite for a local journal, or SQL Server or PostgreSQL for replicated captures."),
            (file, "Path to an existing Cipherazzi journal. The viewer opens it read-only while collection runs."),
            (browse, "Select an existing local capture journal (.db, .sqlite, or .sqlite3)."),
            (server, "Host name or address of the database server. SQL Server also accepts a named instance."),
            (port, "TCP port of the PostgreSQL server."),
            (database, "Name of the server database containing replicated Cipherazzi observations."),
            (integrated, "Connect to SQL Server using your current Windows account."),
            (user, "Database login used to connect to the server."),
            (password, "Password for the database login. Saved connections are encrypted for your Windows account."),
            (encryption, "Require an encrypted connection to the database server."),
            (trust, "Skip validation of the database server's certificate when encryption is required."),
            (connect, "Open the database and display its captured observations. Start the collector separately."),
            (load, "Load an encrypted connection saved by your Windows account on this computer."),
            (save, "Save this server connection encrypted for your Windows account on this computer."));

        // Keep irrelevant authentication controls out of the tab order and the visible form.
        void UpdateFields()
        {
            var sqlite = provider.SelectedIndex == 0;
            var sqlServer = provider.SelectedIndex == 1;
            for (var row = 1; row <= 8; ++row)
            {
                var visible = row switch
                {
                    1 => sqlite,
                    3 => provider.SelectedIndex == 2,
                    5 => sqlServer,
                    6 or 7 => !sqlite && !(sqlServer && integrated.Checked),
                    _ => !sqlite
                };
                foreach (Control control in fields.Controls)
                    if (fields.GetRow(control) == row)
                        control.Visible = visible;
            }
            trust.Enabled = encryption.Checked;
            save.Visible = !sqlite;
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
        connect.Click += async (_, _) =>
        {
            connect.Enabled = false;
            load.Enabled = save.Enabled = false;
            foreach (Control control in fields.Controls)
                if (fields.GetRow(control) < 9)
                    control.Enabled = false;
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
                foreach (Control control in fields.Controls)
                    if (fields.GetRow(control) < 9)
                        control.Enabled = true;
                UpdateFields();
                connect.Enabled = true;
                load.Enabled = save.Enabled = true;
            }
        };
        FormClosing += (_, _) =>
        {
            password.Clear();
            cancellation.Cancel();
        };
        void UpdateTextMetrics()
        {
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
        {
            hints.Dispose();
            cancellation.Dispose();
        }
        base.Dispose(disposing);
    }
}

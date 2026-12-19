using System.Numerics;
using System.Text.Json;

namespace Cipherazzi.Data;

public sealed record MigrationChange(string Key, string Computer, string Application, string Peer, string Change,
    long BaselineObservations, long CurrentObservations, double? BeforePercent, double? AfterPercent);

public sealed record MigrationBaseline(int Schema, DateTimeOffset CapturedUtc, string DatabaseId, string ScopeKey,
    int WindowMinutes, List<string> ClassificationRules, List<ReadinessRow> Rows)
{
    public List<CoverageRow> Coverage { get; init; } = [];
    public const int CurrentSchemaVersion = 2;
    public const int MaximumRows = 20000;
    public const int MaximumWindowMinutes = 525600;
    private const long MaximumFileBytes = 32 * 1024 * 1024;
    private static readonly string[] ExclusivePrefixes =
        [ReadinessRow.KeyEstablishment + ": ", ReadinessRow.ServerAuth + ": ", ReadinessRow.Completion + ": "];
    private const int MaximumRules = 128;
    private const int MaximumScopeKeyLength = 32768;
    private const int MaximumDatabaseIdLength = 256;
    private const int MaximumRuleLength = 128;
    private const int MaximumRowKeyLength = 65536;
    private const int MaximumFieldLength = 4096;
    private const int MaximumCountEntries = 256;
    private const int MaximumCountKeyLength = 512;
    private const long MaximumRowTimeUs = DatabaseSource.MaximumTimeUs -
        DatabaseSource.MaximumTimeUs % DatabaseSource.MicrosecondsPerMillisecond;
    private const int PqKeyDecreaseThresholdPercent = 5;
    private const int UnknownAuthIncreaseThresholdPercent = 10;
    private const int FailureIncreaseThresholdPercent = 5;

    public static MigrationBaseline Capture(PqcSnapshot snapshot, int windowMinutes) =>
        new(CurrentSchemaVersion, DateTimeOffset.UtcNow, snapshot.DatabaseId, snapshot.ScopeKey,
            windowMinutes, snapshot.RuleVersions, snapshot.Rows) { Coverage = [.. snapshot.Coverage] };

    public void Save(string path) => SaveAsync(path).GetAwaiter().GetResult();

    public Task SaveAsync(string path, CancellationToken cancellation = default)
    {
        Validate();
        return ExportFile.WriteAsync(path, async (stream, token) =>
        {
            await JsonSerializer.SerializeAsync(stream, this, cancellationToken: token).ConfigureAwait(false);
            if (stream.Length > MaximumFileBytes)
                throw new InvalidDataException("Baseline exceeds 32 MiB. Narrow the current scope.");
        }, cancellation);
    }

    public static MigrationBaseline Load(string path) => LoadAsync(path).GetAwaiter().GetResult();

    public static async Task<MigrationBaseline> LoadAsync(string path, CancellationToken cancellation = default)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            ExportFile.StreamBufferBytes, FileOptions.Asynchronous);
        if (stream.Length > MaximumFileBytes)
            throw new InvalidDataException("Baseline exceeds 32 MiB.");
        var baseline = await JsonSerializer.DeserializeAsync<MigrationBaseline>(stream, cancellationToken: cancellation)
            .ConfigureAwait(false) ??
            throw new InvalidDataException("The baseline is empty.");
        baseline.Validate();
        return baseline;
    }

    private void Validate()
    {
        static bool InvalidField(string? value) => value is null || value.Length > MaximumFieldLength;

        // Comparison categories are exclusive per observation; decimal sums also reject overflowing input.
        if (Schema != CurrentSchemaVersion || Rows is null || Rows.Count > MaximumRows ||
            Coverage is null || Coverage.Count > MaximumRows ||
            Coverage.Any(row => row is null || InvalidField(row.Computer) || InvalidField(row.Status) ||
                row.Sessions < 0 || row.Packets < 0 || row.Losses < 0 || row.Truncated < 0 ||
                row.InspectionLimits < 0 || row.LastUpdatedUs is < 0 or > DatabaseSource.MaximumTimeUs) ||
            Coverage.DistinctBy(row => row.Computer, StringComparer.Ordinal).Count() != Coverage.Count ||
            ClassificationRules is null || ClassificationRules.Count > MaximumRules ||
            ScopeKey is null || ScopeKey.Length > MaximumScopeKeyLength ||
            string.IsNullOrEmpty(DatabaseId) || DatabaseId.Length > MaximumDatabaseIdLength ||
            ClassificationRules.Any(rule => string.IsNullOrEmpty(rule) || rule.Length > MaximumRuleLength) ||
            WindowMinutes is < 0 or > MaximumWindowMinutes ||
            Rows.Any(row => row is null || string.IsNullOrEmpty(row.Key) || row.Key.Length > MaximumRowKeyLength ||
                InvalidField(row.Computer) || InvalidField(row.Application) ||
                InvalidField(row.Peer) || InvalidField(row.Transport) ||
                row.FirstUs < 0 || row.LastUs < row.FirstUs || row.LastUs > MaximumRowTimeUs ||
                row.Counts is null || row.Counts.Count > MaximumCountEntries ||
                row.Counts.Keys.Any(key => key.Length > MaximumCountKeyLength) ||
                row.Total < 0 || row.Counts.Values.Any(count => count < 0 || count > row.Total) ||
                ExclusivePrefixes.Any(prefix =>
                    row.Counts.Where(count => count.Key.StartsWith(prefix, StringComparison.Ordinal))
                        .Sum(count => (decimal)count.Value) > row.Total)) ||
            Rows.DistinctBy(row => row.Key, StringComparer.OrdinalIgnoreCase).Count() != Rows.Count)
            throw new InvalidDataException("The baseline format or counts are invalid.");
    }

    public List<MigrationChange> Compare(PqcSnapshot current, int windowMinutes, int minimumSamples)
    {
        if (minimumSamples < 1)
            throw new ArgumentOutOfRangeException(nameof(minimumSamples));
        if (ScopeKey != current.ScopeKey || WindowMinutes != windowMinutes)
            throw new InvalidDataException("Baseline scope and time-window length must match the current view.");
        if (Rows.Count > 0 && current.Rows.Count > 0 && !ClassificationRules.SequenceEqual(current.RuleVersions))
            throw new InvalidDataException(
                "Classification rules differ. Capture a baseline using the current classification rules.");
        var before = Rows.ToDictionary(row => row.Key, StringComparer.OrdinalIgnoreCase);
        var changes = new List<MigrationChange>();
        // Session counters include traffic outside filters. Keep capture warnings separate from protocol changes.
        var previousHealth = Coverage.ToDictionary(row => row.Computer, StringComparer.Ordinal);
        foreach (var row in current.Coverage)
        {
            if (!previousHealth.Remove(row.Computer, out var old))
            {
                Warn(row.Computer, "No baseline capture health");
                continue;
            }
            if (old.Losses != row.Losses || old.Truncated != row.Truncated ||
                old.InspectionLimits != row.InspectionLimits)
                Warn(row.Computer, $"Session losses {old.Losses:N0} → {row.Losses:N0}, " +
                    $"truncated {old.Truncated:N0} → {row.Truncated:N0}, " +
                    $"limited {old.InspectionLimits:N0} → {row.InspectionLimits:N0}");
        }
        foreach (var name in previousHealth.Keys)
            Warn(name, "No current capture health");
        void Warn(string computer, string reason)
        {
            if (Rows.Count > 0 && current.Rows.Count > 0)
                changes.Add(new("coverage:" + computer, computer, "", "", "Coverage warning – " + reason,
                    0, 0, null, null));
        }

        foreach (var row in current.Rows)
        {
            if (!before.Remove(row.Key, out var baseline))
            {
                changes.Add(new(row.Key, row.Computer, row.Application, row.Peer, "New observed cohort",
                    0, row.Total, null, null));
                continue;
            }
            void Add(string text, double? first = null, double? last = null) =>
                changes.Add(new(row.Key, row.Computer, row.Application,
                    row.Peer, text, baseline.Total, row.Total, first, last));
            if (baseline.Total < minimumSamples || row.Total < minimumSamples)
            {
                Add("Insufficient samples for comparison");
                continue;
            }
            if (baseline.PqKeys > 0 && baseline.ClassicalKeys == 0 && row.ClassicalKeys > 0)
                Add("Classical key establishment newly observed after PQ selection");
            if (baseline.PqAuth > 0 && baseline.ClassicalAuth == 0 && row.ClassicalAuth > 0)
                Add("Classical server authentication newly observed after PQ authentication");
            void CompareShare(string label, long first, long last, int threshold, bool decrease = false)
            {
                // Compare exact ratios even at the threshold and with 64-bit observation counts.
                var difference = (BigInteger)last * baseline.Total - (BigInteger)first * row.Total;
                if ((decrease ? -difference : difference) * 100 >= (BigInteger)threshold * baseline.Total * row.Total)
                    Add(label, first * 100.0 / baseline.Total, last * 100.0 / row.Total);
            }
            CompareShare("PQ key-selection share decreased", baseline.PqKeys, row.PqKeys,
                PqKeyDecreaseThresholdPercent, decrease: true);
            CompareShare("Endpoint outcome coverage decreased", baseline.Complete + baseline.Failures,
                row.Complete + row.Failures, UnknownAuthIncreaseThresholdPercent, decrease: true);
            CompareShare("Unknown server-authentication share increased", baseline.UnknownAuth, row.UnknownAuth,
                UnknownAuthIncreaseThresholdPercent);
            CompareShare("Endpoint-reported failure share increased", baseline.Failures, row.Failures,
                FailureIncreaseThresholdPercent);
        }
        foreach (var row in before.Values)
            changes.Add(new(row.Key, row.Computer, row.Application, row.Peer, "Cohort not observed in current scope",
                row.Total, 0, null, null));
        return changes;
    }
}

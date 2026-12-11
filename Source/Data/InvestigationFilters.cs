using System.Data.Common;
using System.Globalization;
using System.Text.Json;
using System.Xml.Linq;

namespace Cipherazzi.Data;

// The Collector flattens adapter socket objects when writing endpoint_events.detail_json.
public static class EndpointSocketFields
{
    public const string LocalAddress = "local_address", LocalPort = "local_port";
    public const string RemoteAddress = "remote_address", RemotePort = "remote_port";
}

public enum InvestigationTarget { Connections, Endpoints }
public enum ObservationField
{
    Computer, Process, ClientProcess, ServerProcess, ServerName, ClientAddress, ServerAddress,
    ClientPort, ServerPort, ProcessId, Protocol, Transport, Cipher, Group, State, KeyClass, Provider
}
public enum FilterComparison { Contains, Equals, StartsWith, NotEquals, Observed, NotObserved }

public sealed record FieldFilter(ObservationField Field, FilterComparison Comparison, string Value = "")
{
    public const int MaximumValueLength = 256;
    private const int MaximumPort = 65535;

    public bool Numeric => Field is ObservationField.ClientPort or ObservationField.ServerPort or
        ObservationField.ProcessId;
    public bool NeedsValue => Comparison is not (FilterComparison.Observed or FilterComparison.NotObserved);

    internal void Validate()
    {
        if (!Enum.IsDefined(Field) || !Enum.IsDefined(Comparison) || Value is null ||
            Value.Length > MaximumValueLength || Value.Contains('\0') || NeedsValue && Value.Length == 0)
            throw new InvalidDataException(
                $"Supply a supported filter and a value of at most {MaximumValueLength} characters.");
        if (Numeric && NeedsValue && (Comparison is not (FilterComparison.Equals or FilterComparison.NotEquals) ||
            !long.TryParse(Value, NumberStyles.None, CultureInfo.InvariantCulture, out var value) ||
            value < 1 || value > (Field == ObservationField.ProcessId ? uint.MaxValue : MaximumPort)))
            throw new InvalidDataException(
                "Ports and process IDs require a positive number and an equality comparison.");
    }
}

public sealed record Query(string Search, string Protocol, bool Incomplete, PageCursor Before,
    int PageSize = Database.PageSize)
{
    public const int MaximumSearchLength = FieldFilter.MaximumValueLength;
    public const int MaximumProtocolLength = 64;
    public const int MaximumConditions = 16;

    public long FromUs { get; init; }
    public long ToUs { get; init; } = long.MaxValue;
    public IReadOnlyList<FieldFilter> Conditions { get; init; } = [];
    public bool IncludeHttp { get; init; } = true;
    public bool IncludeLoopback { get; init; } = true;
    public bool HasDateRange => FromUs != 0 || ToUs != long.MaxValue;
    public bool HasAdvancedFilters => HasDateRange || Conditions.Count > 0;
    public string FilterKey => JsonSerializer.Serialize(new
    { Search, Protocol, Incomplete, Conditions, IncludeHttp, IncludeLoopback });
    public string CacheKey => FilterKey + "\0" + FromUs + "\0" + ToUs;
    public string ScopeKey => FilterKey + "\0" + (HasDateRange ? $"{FromUs == 0}|{ToUs == long.MaxValue}|" +
        (ToUs == long.MaxValue ? "" : (ToUs - FromUs).ToString(CultureInfo.InvariantCulture)) : "");

    public void Validate(InvestigationTarget target = InvestigationTarget.Connections)
    {
        if (Search is null || Protocol is null || Search.Length > MaximumSearchLength || Search.Contains('\0') ||
            Protocol.Length > MaximumProtocolLength || FromUs < 0 || FromUs > DatabaseSource.MaximumTimeUs ||
            ToUs < FromUs || ToUs != long.MaxValue && ToUs > DatabaseSource.MaximumTimeUs || Conditions is null ||
            Conditions.Count > MaximumConditions ||
            PageSize is < Database.MinimumPageSize or > Database.MaximumPageSize)
            throw new InvalidDataException(
                $"Choose valid dates, at most {MaximumConditions} conditions, and a page size from " +
                $"{Database.MinimumPageSize} to {Database.MaximumPageSize}.");
        foreach (var condition in Conditions)
        {
            if (condition is null || target == InvestigationTarget.Connections &&
                condition.Field == ObservationField.Provider)
                throw new InvalidDataException("Provider conditions apply to endpoint reports.");
            condition.Validate();
        }
    }

    public Query CopyScope() => this with { Before = PageCursor.Newest, Conditions = Conditions.ToArray() };
}

public sealed record SavedSearch(string Name, InvestigationTarget Target, Query Query)
{
    public const int MaximumNameLength = 80;

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Name) || Name.Length > MaximumNameLength || Name.Any(char.IsControl) ||
            !Enum.IsDefined(Target))
            throw new InvalidDataException($"Supply a saved-search name of at most {MaximumNameLength} characters.");
        Query.Validate(Target);
    }

    public XElement ToXml() => new("search", new XAttribute("name", Name), new XAttribute("target", Target),
        new XAttribute("text", Query.Search), new XAttribute("protocol", Query.Protocol),
        new XAttribute("partial", Query.Incomplete), new XAttribute("fromUs", Query.FromUs),
        new XAttribute("toUs", Query.ToUs), Query.Conditions.Select(condition => new XElement("condition",
            new XAttribute("field", condition.Field), new XAttribute("comparison", condition.Comparison),
            new XAttribute("value", condition.Value))));

    public static SavedSearch FromXml(XElement element)
    {
        // Validate the serialized scope before restoring its typed conditions.
        if (element.Name != "search" || element.Elements().Any(child => child.Name != "condition") ||
            element.Nodes().OfType<XText>().Any(text => !string.IsNullOrWhiteSpace(text.Value)) ||
            element.Attributes().Any(attribute => attribute.Name.NamespaceName.Length > 0 ||
                attribute.Name.LocalName is not ("name" or "target" or "text" or "protocol" or
                    "partial" or "fromUs" or "toUs")))
            throw new InvalidDataException("Saved search contains an unknown setting.");
        if (!Enum.TryParse<InvestigationTarget>((string?)element.Attribute("target"), out var target))
            throw new InvalidDataException("Choose a supported saved-search target.");
        var conditions = element.Elements("condition").Select(condition =>
        {
            if (condition.HasElements ||
                condition.Nodes().OfType<XText>().Any(text => !string.IsNullOrWhiteSpace(text.Value)) ||
                condition.Attributes().Any(attribute =>
                    attribute.Name.NamespaceName.Length > 0 ||
                    attribute.Name.LocalName is not ("field" or "comparison" or "value")) ||
                !Enum.TryParse<ObservationField>((string?)condition.Attribute("field"), out var field) ||
                !Enum.TryParse<FilterComparison>((string?)condition.Attribute("comparison"), out var comparison))
                throw new InvalidDataException("Saved search contains an unsupported condition.");
            return new FieldFilter(field, comparison, (string?)condition.Attribute("value") ?? "");
        }).ToArray();
        var result = new SavedSearch((string?)element.Attribute("name") ?? "", target,
            new((string?)element.Attribute("text") ?? "", (string?)element.Attribute("protocol") ?? "",
                (bool?)element.Attribute("partial") ?? false, PageCursor.Newest)
            {
                FromUs = (long?)element.Attribute("fromUs") ?? 0,
                ToUs = (long?)element.Attribute("toUs") ?? long.MaxValue,
                Conditions = conditions
            });
        result.Validate();
        return result;
    }
}

internal static class InvestigationSql
{
    internal static string Escape(string text) => text.Replace("\\", "\\\\").Replace("%", "\\%")
        .Replace("_", "\\_").Replace("[", "\\[");

    internal static (long From, long To) Bounds(Query query, long from, long to) =>
        query.HasDateRange ? (query.FromUs, query.ToUs) : (from, to);

    internal static string AnyHttpHost(DatabaseSource source, Func<string, string> predicate)
    {
        // Escaped keys retain full JSON evaluation; ordinary documents can skip an absent host array.
        var document = source.JsonWithProperty("c.crypto_json", "http_hosts");
        var rows = source.Provider switch
        {
            DatabaseProvider.SqlServer => $"OPENJSON({document}) host_fields CROSS APPLY " +
                "OPENJSON(CASE WHEN host_fields.[type] IN (4,5) THEN host_fields.value ELSE '[]' END) h",
            DatabaseProvider.PostgreSql => "JSONB_ARRAY_ELEMENTS_TEXT(CASE WHEN " +
                $"JSONB_TYPEOF(({document})::jsonb->'http_hosts')='array' THEN " +
                $"({document})::jsonb->'http_hosts' ELSE '[]'::jsonb END) h(value)",
            _ => "json_each(c.crypto_json,'$.http_hosts') h"
        };
        var type = source.Provider switch
        {
            DatabaseProvider.SqlServer => source.JsonKeyEquals("host_fields.[key]", "http_hosts") +
                " AND h.type=1 AND ",
            DatabaseProvider.Sqlite => "h.type='text' AND ",
            _ => ""
        };
        var matches = $"EXISTS (SELECT 1 FROM {rows} WHERE {type}{predicate("h.value")})";
        return source.Provider == DatabaseProvider.Sqlite ?
            "CASE WHEN c.http_hosts THEN " + matches + " ELSE 0 END" : matches;
    }

    internal static List<string> Conditions(DatabaseSource source, Query query, DbCommand command, bool endpoint)
    {
        query.Validate(endpoint ? InvestigationTarget.Endpoints : InvestigationTarget.Connections);
        var document = endpoint ? source.SafeJson("e.detail_json") : "c.crypto_json";
        string Json(string path) => endpoint ? source.JsonValue(document, path) : source.Evidence(path);
        var role = endpoint ? $"LOWER(COALESCE({Json("assessment.local_role")},{Json("role")},''))" : "";
        string EndpointValue(bool local, string field)
        {
            var key = field == "port" ?
                (local ? EndpointSocketFields.LocalPort : EndpointSocketFields.RemotePort) :
                (local ? EndpointSocketFields.LocalAddress : EndpointSocketFields.RemoteAddress);
            // Continue reading journals with the original nested adapter representation.
            return $"COALESCE({Json(key)},{Json((local ? "local." : "remote.") + field)})";
        }
        string Socket(string side, string field)
        {
            if (!endpoint)
                return $"c.{(side == "client" ? "source" : "destination")}_{field}";
            var value = $"CASE WHEN {role}='{side}' THEN {EndpointValue(true, field)} " +
                $"WHEN {role}='{(side == "client" ? "server" : "client")}' THEN {EndpointValue(false, field)} END";
            return field == "port" ? $"CAST(({value}) AS BIGINT)" : value;
        }
        string[] Process(string side) => endpoint ?
            [$"CASE WHEN {role}='{side}' THEN {Json("assessment.process")} END",
             $"CASE WHEN {role}='{side}' THEN {Json("assessment.path")} END"] :
            [$"c.{(side == "client" ? "source" : "destination")}_process",
             $"c.{(side == "client" ? "source" : "destination")}_path"];
        string[] Fields(ObservationField field) => field switch
        {
            ObservationField.Computer => ["s.computer_name"],
            ObservationField.Process => endpoint ? [Json("assessment.process"), Json("assessment.path")] :
                ["c.source_process", "c.source_path", "c.destination_process", "c.destination_path"],
            ObservationField.ClientProcess => Process("client"),
            ObservationField.ServerProcess => Process("server"),
            ObservationField.ServerName => endpoint ? [$"COALESCE({Json("assessment.server_name")},e.peer)"] :
                [$"COALESCE(NULLIF(c.sni,''),{Json("http_host")},c.destination_address)"],
            ObservationField.ClientAddress => [Socket("client", "address")],
            ObservationField.ServerAddress => [Socket("server", "address")],
            ObservationField.ClientPort => [Socket("client", "port")],
            ObservationField.ServerPort => [Socket("server", "port")],
            ObservationField.ProcessId => endpoint ? ["e.pid"] : ["c.source_pid", "c.destination_pid"],
            ObservationField.Protocol => [endpoint ? "e.protocol" : "c.tls_name"],
            ObservationField.Transport => endpoint ? [Json("transport"), Json("assessment.crypto.transport")] :
                [$"COALESCE({Json("transport")},'TCP')"],
            ObservationField.Cipher => endpoint ? ["e.cipher"] : ["c.cipher_name", "c.encryption"],
            ObservationField.Group => [endpoint ? Json("assessment.group_name") : "c.group_name"],
            ObservationField.State => [endpoint ? "e.result" : "c.state"],
            ObservationField.KeyClass => [Json(endpoint ? "assessment.crypto.group_class" : "group_class")],
            ObservationField.Provider => ["e.provider"],
            _ => throw new InvalidDataException("Unsupported observation field.")
        };
        var predicates = new List<string>();

        // Global visibility filters share the same scope across grids, analytics, and exports.
        if (!query.IncludeHttp)
            predicates.Add($"COALESCE({(endpoint ? "e.protocol" : "c.tls_name")},'') " +
                "NOT IN ('HTTP','HTTP/1.0','HTTP/1.1')");
        if (!query.IncludeLoopback)
        {
            var local = endpoint ? EndpointValue(true, "address") : "c.source_address";
            var remote = endpoint ? EndpointValue(false, "address") : "c.destination_address";
            string Loopback(string address) => $"(COALESCE({address},'') LIKE '127.%' OR " +
                $"COALESCE({address},'') IN ('::1','0:0:0:0:0:0:0:1') OR " +
                $"LOWER(COALESCE({address},'')) LIKE '::ffff:127.%' OR " +
                $"LOWER(COALESCE({address},'')) LIKE '::ffff:7f__:%')";
            var captured = endpoint ? Json("assessment.crypto.loopback") : Json("loopback");
            predicates.Add($"NOT (COALESCE(CAST({captured} AS VARCHAR(5)),'') IN ('true','1') OR " +
                $"{Loopback(local)} OR {Loopback(remote)} OR " +
                $"(COALESCE({local},'')<>'' AND COALESCE({local},'')=COALESCE({remote},'')))");
        }

        // Every user value is bound; multiple conditions intersect and multi-owner fields retain any-match semantics.
        for (var index = 0; index < query.Conditions.Count; index++)
        {
            var condition = query.Conditions[index];
            var fields = Fields(condition.Field);
            var httpHosts = !endpoint && condition.Field == ObservationField.ServerName;
            var observed = "(" + string.Join(" OR ", fields.Select(field =>
                $"({field} IS NOT NULL AND {field}<>{(condition.Numeric ? "0" : "''")})")) + ")";
            if (httpHosts)
                observed = $"({observed} OR {AnyHttpHost(source, field => field + "<>''")})";
            if (!condition.NeedsValue)
            {
                predicates.Add(condition.Comparison == FilterComparison.Observed ? observed : "NOT " + observed);
                continue;
            }
            var parameter = "@condition" + index;
            var text = condition.Value;
            object value = condition.Numeric ? long.Parse(condition.Value, CultureInfo.InvariantCulture) :
                condition.Comparison == FilterComparison.Contains ? "%" + Escape(text) + "%" :
                condition.Comparison == FilterComparison.StartsWith ? Escape(text) + "%" : text;
            DatabaseSource.AddParameter(command, parameter, value);
            string Match(string field) => condition.Numeric ?
                $"{field}={parameter}" :
                condition.Comparison is FilterComparison.Contains or FilterComparison.StartsWith ?
                source.TextMatch(command, field, parameter, text, condition.Comparison == FilterComparison.StartsWith) :
                source.TextEquals(command, field, parameter, text);
            var matches = "(" + string.Join(" OR ", fields.Select(Match)) +
                (httpHosts ? " OR " + AnyHttpHost(source, Match) : "") + ")";
            predicates.Add(condition.Comparison == FilterComparison.NotEquals ? observed + " AND NOT " +
                "(" + string.Join(" OR ", fields.Select(field => condition.Numeric ?
                    $"COALESCE({field},0)={parameter}" :
                    source.TextEquals(command, $"COALESCE({field},'')", parameter, text))) +
                (httpHosts ? " OR " + AnyHttpHost(source, Match) : "") + ")" : matches);
        }
        return predicates;
    }

    internal static string EndpointWhere(DatabaseSource source, Query query, DbCommand command,
        long from = 0, long to = long.MaxValue, bool operationTime = false)
    {
        var conditions = Conditions(source, query, command, true);
        var time = operationTime ? $"COALESCE({source.JsonScalar("e.detail_json", "assessment.first_us",
            integer: true, minimum: 0, maximum: CertificateInventory.MaximumTimeUs)},e.timestamp_us)" :
            "e.timestamp_us";
        var bounds = Bounds(query, from, to);
        if (bounds.From > 0)
        {
            conditions.Add(time + ">=@since");
            DatabaseSource.AddParameter(command, "@since", bounds.From);
        }
        if (bounds.To < long.MaxValue)
        {
            conditions.Add(time + "<=@until");
            DatabaseSource.AddParameter(command, "@until", bounds.To);
        }
        if (query.Protocol.Length > 0)
        {
            conditions.Add("e.protocol=@version");
            DatabaseSource.AddParameter(command, "@version", query.Protocol);
        }
        if (query.Incomplete)
            conditions.Add("1=0");
        if (query.Search.Length > 0)
        {
            var document = source.SafeJson("e.detail_json");
            conditions.Add("(" + string.Join(" OR ", new[] { "e.peer", "e.provider", "e.kind", "e.result", "e.cipher",
                "e.protocol", "s.computer_name", source.JsonValue(document, "assessment.process"),
                source.JsonValue(document, "assessment.path"), source.JsonValue(document, "assessment.server_name"),
                source.JsonValue(document, "assessment.group_name"),
                source.JsonValue(document, "assessment.crypto.group_class"),
                source.JsonValue(document, "assessment.crypto.transport"),
                source.JsonValue(document, "assessment.key_exchange"),
                source.JsonValue(document, "assessment.authentication") }.Select(field =>
                    source.TextMatch(command, field, "@endpointPattern", query.Search))) + ")");
            DatabaseSource.AddParameter(command, "@endpointPattern", "%" + Escape(query.Search) + "%");
        }
        return conditions.Count == 0 ? "1=1" : string.Join(" AND ", conditions);
    }
}

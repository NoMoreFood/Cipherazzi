using System.Data;
using System.Data.Common;
using System.Text.Json;
using System.Xml.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Cipherazzi.Data;

public static class ConfigurationXml
{
    public static XElement? ReadRoot(string path, string description = "Configuration")
    {
        using var input = File.OpenRead(path);
        CheckSize(input, description);
        return XDocument.Load(input).Root;
    }

    public static void CheckSize(Stream stream, string description = "Configuration")
    {
        if (stream.Length > DatabaseSource.MaximumConfigBytes)
            throw new InvalidDataException($"{description} exceeds {DatabaseSource.MaximumConfigBytes / 1024} KiB.");
    }

    public static bool HasUnexpectedContent(XElement element, IReadOnlyCollection<string> attributes,
        params string[] children) =>
        element.Attributes().Any(attribute => attribute.Name.Namespace != XNamespace.None ||
            !attributes.Contains(attribute.Name.LocalName)) ||
        element.Elements().Any(child => child.Name.Namespace != XNamespace.None ||
            !children.Contains(child.Name.LocalName)) ||
        element.Nodes().OfType<XText>().Any(text => !string.IsNullOrWhiteSpace(text.Value));
}

public sealed class PolicyEvaluator
{
    public const int MaximumPolicies = 128;

    private readonly CompiledPolicy[] policies;
    public IReadOnlyList<CryptoPolicy> Policies => policies.Select(policy => policy.Policy.Clone()).ToArray();
    public string Fingerprint { get; }

    public PolicyEvaluator(IEnumerable<CryptoPolicy> policies)
    {
        this.policies = policies.Select(policy => new CompiledPolicy(policy)).ToArray();
        ValidateNames(this.policies.Select(policy => policy.Policy.Name));
        Fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n',
            this.policies.Select(policy => policy.Policy.ToXml().ToString(SaveOptions.DisableFormatting))))));
    }

    public static void ValidateNames(IEnumerable<string> names)
    {
        var unique = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in names)
            if (!unique.Add(name) || unique.Count > MaximumPolicies)
                throw new InvalidDataException(
                    $"Policy names must be unique; at most {MaximumPolicies} policies are supported.");
    }

    public static PolicyEvaluator Load(string path)
    {
        // Accept the policy section exported by the viewer without requiring desktop settings.
        var root = ConfigurationXml.ReadRoot(path, "Policy configuration");
        if (root?.Name != "cipherazzi" || root.Elements("policies").Count() != 1 ||
            root.Element("policies") is not { } section ||
            ConfigurationXml.HasUnexpectedContent(section, [], "policy"))
            throw new InvalidDataException("Expected a cipherazzi configuration with a policies section.");
        return new(section.Elements("policy").Select(CryptoPolicy.FromXml));
    }

    public List<PolicyResult> Evaluate(FlowEvidence flow) => policies.Where(policy => policy.Policy.Applies(flow))
        .Select(policy => policy.EvaluateApplicable(flow)).ToList();

    public static string EndpointMatchSql(DatabaseSource source, string document, string connection) =>
        $"{connection}.run_id={source.JsonScalar(document, "matched_run_id")} AND " +
        $"{connection}.flow_id={source.JsonScalar(document, "matched_flow_id", integer: true, minimum: 1)}";

    // Reads assessed endpoint reports that no captured connection represents, so each is evaluated once. The
    // caller has already added the parameters that its endpoint filter uses to the command.
    internal static IEnumerable<(FlowEvidence Flow, string Protocol)> UnassociatedEndpoints(DatabaseSource source,
        DbCommand command, string where, CancellationToken cancellation)
    {
        var endpointJson = source.SafeJson("e.detail_json");
        var assessment = source.Provider == DatabaseProvider.SqlServer ? $"JSON_QUERY({endpointJson},'$.assessment')" :
            source.JsonValue(endpointJson, "assessment");
        command.CommandText = $"""
            SELECT e.id,s.computer_name,e.detail_json,e.protocol,e.timestamp_us,e.run_id
            FROM {source.Prefix}endpoint_events e JOIN {source.Prefix}capture_sessions s ON s.id=e.run_id
            WHERE {where} AND {assessment} IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM {source.Prefix}connections c
                    WHERE {EndpointMatchSql(source, "e.detail_json", "c")})
            ORDER BY e.timestamp_us,e.id
            """;
        using var registration = cancellation.Register(command.Cancel);
        using var reader = command.ExecuteReader(cancellation);
        while (reader.Read(cancellation))
            if (EndpointEvidence(reader.GetString(2), reader.GetString(1), reader.GetString(0), reader.GetString(5),
                Convert.ToInt64(reader[4]), reader.GetString(3)) is { } flow)
                yield return (flow, reader.GetString(3));
    }

    private static readonly HashSet<string> RecordedNonTlsProtocols = new(StringComparer.Ordinal)
    {
        "SSH 2.0", "Unknown", "WireGuard", "IKEv1", "IKEv2", "OpenVPN", "SMB", "RDP", "TDS", "Kerberos", "LDAP",
        "HTTP", "DCE/RPC", "SMTP", "IMAP", "POP3", "FTP", "PostgreSQL", "MySQL", "IPsec", "DNS", "RADIUS",
        "Redis", "MongoDB", "MQTT", "AMQP", "SSH 1.x", "Google QUIC", "SCTP", "RDP-UDP", "PPTP", "L2TP", "MACsec"
    };
    internal static string NonTlsProtocolNamesSql { get; } =
        string.Join(',', RecordedNonTlsProtocols.Select(name => $"'{name}'"));

    // Unselected and unfamiliar TLS wire versions remain eligible for partial-observation assessment.
    private static string ProtocolName(string recorded) => recorded switch
    {
        "SSH 2.0" => "SSH",
        "Raw cryptography" => "Unknown",
        var name when RecordedNonTlsProtocols.Contains(name) => name,
        var name when name.StartsWith("DTLS", StringComparison.Ordinal) => "DTLS",
        _ => "TLS"
    };

    public static FlowEvidence ConnectionEvidence(IDataRecord record, string computer, string keyContext = "")
    {
        string Text(string name) => record[name] is DBNull ? "" : Convert.ToString(record[name]) ?? "";

        // Read a complete committed observation, including linked and reported certificate evidence.
        FlowEvidence Observation() => new()
        {
            Id = Convert.ToInt64(record["policy_observation_id"]),
            RunId = Text("run_id"),
            FlowId = Convert.ToInt64(record["flow_id"]),
            FirstUs = Convert.ToInt64(record["first_us"]),
            Computer = computer,
            ClientProcess = Text("source_process"),
            ClientPath = Text("source_path"),
            ServerProcess = Text("destination_process"),
            ServerPath = Text("destination_path"),
            ServerName = Text("sni") is { Length: > 0 } name ? name : Text("destination_address"),
            Protocol = ProtocolName(Text("policy_protocol")),
            Tls = record["tls_version"] is DBNull ? 0 : Convert.ToInt32(record["tls_version"]),
            CipherId = record["cipher_id"] is DBNull ? -1 : Convert.ToInt32(record["cipher_id"]),
            KeyBits = Text("encryption") == "NULL" ? 0 :
                record["key_bits"] is DBNull ? -1 : Convert.ToInt32(record["key_bits"]),
            GroupName = Text("group_name"),
            EchOffered = Convert.ToInt32(record["policy_ech_offered"]) != 0
        };
        var flow = Observation();
        try
        {
            var json = Text("metadata_json");
            if (json.Length > DatabaseSource.MaximumJsonEvidenceBytes)
                throw new JsonException("Observation evidence exceeds the inspection bound.");
            return flow.Decode(json, Text("policy_certificate_facts"), Text("key_exchange"), Text("authentication"),
                protocol: flow.Protocol, keyContext: keyContext);
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or
            FormatException or OverflowException)
        {
            // Discard partial signatures and protocol selections while preserving the recorded observation identity.
            flow = Observation();
            flow.Decode("{}", "", "", "", protocol: flow.Protocol);
            flow.EvidenceError = "Recorded cryptographic evidence could not be read";
            return flow;
        }
    }

    public static FlowEvidence? EndpointEvidence(string json, string computer, string id, string runId = "",
        long timestampUs = 0, string? recordedProtocol = null, FindingPolicy? findings = null)
    {
        // Structured journal identity determines policy scope; JSON supplies only the corresponding evidence.
        var protocol = recordedProtocol is null ? null : ProtocolName(recordedProtocol);
        try
        {
            var flow = DecodeEndpoint(json, computer, id, protocol, findings);
            return flow is null ? null : flow with { RunId = runId };
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or KeyNotFoundException or
            FormatException or OverflowException)
        {
            return new FlowEvidence
            {
                Computer = computer,
                FirstUs = timestampUs,
                LastUs = timestampUs,
                EndpointEventId = id,
                RunId = runId,
                EvidenceError = "Recorded endpoint assessment could not be read"
            }
                .Decode("{\"evidence_source\":\"Endpoint\"}", "", "", "", protocol: protocol);
        }
    }

    private static FlowEvidence? DecodeEndpoint(string json, string computer, string id, string? protocol,
        FindingPolicy? findings)
    {
        using var document = Insights.ParseEndpointEvidence(json);
        if (!document.RootElement.TryGetProperty("assessment", out var assessment))
            return null;
        string Text(string name) => assessment.TryGetProperty(name, out var value) ? value.ToString() : "";
        var role = Text("local_role");
        var process = Text("process");
        var path = Text("path");

        // Invalid operation times cannot define a cohort or suppress a recorded endpoint assessment.
        var firstUs = assessment.GetProperty("first_us").GetInt64();
        var lastUs = assessment.TryGetProperty("last_us", out var last) ? last.GetInt64() : firstUs;
        if (firstUs < 0 || lastUs < firstUs || lastUs > DatabaseSource.MaximumTimeUs)
            throw new JsonException("Invalid endpoint operation times.");

        // Only an explicit endpoint assertion establishes resumption. A PSK alone is inconclusive.
        var resumed = document.RootElement.TryGetProperty("session_resumed", out var flag) &&
            flag.ValueKind == JsonValueKind.True;

        // Unassociated reports retain their own identity, role, and evidence source.
        return new FlowEvidence
        {
            FirstUs = firstUs,
            LastUs = lastUs,
            ServerPort = assessment.TryGetProperty("server_port", out var port) ? port.GetInt32() : 0,
            Computer = computer,
            EndpointEventId = id,
            ClientProcess = role == "Client" ? process : "",
            ClientPath = role == "Client" ? path : "",
            ServerProcess = role == "Server" ? process : "",
            ServerPath = role == "Server" ? path : "",
            EndpointProcess = role == "Unknown" ? process : "",
            EndpointPath = role == "Unknown" ? path : "",
            ServerName = Text("server_name"),
            GroupName = Text("group_name"),
            CipherId = document.RootElement.TryGetProperty("cipher_id", out var cipher) &&
                cipher.ValueKind == JsonValueKind.Number && cipher.TryGetInt32(out var idValue) && idValue > 0 ?
                idValue : -1,
            Tls = assessment.GetProperty("tls_version").GetInt32()
        }.Decode(assessment.GetProperty("crypto").GetRawText(), Text("certificate_facts"),
            Text("key_exchange"), Text("authentication"), protocol: protocol,
            keyContext: resumed ? "Session Resumed" : "", findings: findings);
    }
}

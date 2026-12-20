using System.Data.Common;
using System.Text.Json;

namespace Cipherazzi.Data;

using EvidenceKey = (string Json, string Certificates, string Exchange, string Authentication, int Tls, bool Ech,
    string KeyContext, int CipherId, int KeyBits);
using ProfileKey = (string Computer, string Client, string ClientPath, string Server, string ServerPath, string Peer,
    int Port, FlowEvidence Evidence);

public sealed record CertificateEvidence(string Role, string KeyOid, string SignatureOid,
    string KeyClass, string SignatureClass);

[Flags]
internal enum ApplicationEvidence { Tds = 1, Rdp = 2, Ntlm = 4, Kerberos = 8, Cleartext = 16 }

internal sealed record ServerIdentity(string Status, string Key, bool IssuerChanged, long ExpiresUs);

public sealed record FlowEvidence
{
    public long Id { get; init; }
    public string RunId { get; init; } = "";
    public long FlowId { get; init; }
    public long FirstUs { get; init; }
    public long LastUs { get; init; }
    public int ServerPort { get; init; }
    public string Computer { get; init; } = "";
    public string ClientProcess { get; init; } = "";
    public string ClientPath { get; init; } = "";
    public string ServerProcess { get; init; } = "";
    public string ServerPath { get; init; } = "";
    public string ServerName { get; init; } = "";
    public string EndpointEventId { get; init; } = "";
    public string EndpointProcess { get; init; } = "";
    public string EndpointPath { get; init; } = "";
    public string EvidenceSource { get; private set; } = "Packet";
    public string Protocol { get; internal set; } = "TLS";
    public string EvidenceError { get; internal set; } = "";
    public string Transport { get; private set; } = "TCP";
    public int Tls { get; init; }
    public int CipherId { get; init; } = -1;
    public int KeyBits { get; internal set; } = -1;
    public string Exchange { get; private set; } = "";
    public bool EchOffered { get; init; }
    public int GroupId { get; private set; } = -1;
    public string GroupName { get; init; } = "";
    public string GroupStatus { get; private set; } = "";
    public string KeyClass { get; private set; } = "Not observed";
    public string ServerAuth { get; private set; } = "Not observed";
    public string ClientAuth { get; private set; } = "Not observed";
    public string Completion { get; private set; } = "Not confirmed";
    public string PeerVerification { get; private set; } = "Not reported";
    public string RuleVersion { get; private set; } = "Not recorded";
    public string ChainSignatures { get; private set; } = "Not observed";
    public string CertificateKeys { get; private set; } = "Not observed";
    internal string[] CountKeys { get; private set; } = [];
    public HashSet<int> ServerSignatureIds { get; } = [];
    public HashSet<int> ClientSignatureIds { get; } = [];
    public List<CertificateEvidence> Certificates { get; } = [];
    public List<string> MissingEvidence { get; } = [];
    internal ServerIdentity? ServerIdentity { get; private set; }
    internal ApplicationEvidence Application { get; set; }
    internal List<(ApplicationEvidence Kind, PolicyIssue Issue)> ApplicationIssues { get; } = [];
    internal JsonElement ProtocolEvidence { get; private set; }

    internal FlowEvidence Decode(string json, string certificateFacts, string keyExchange, string authentication,
        bool compact = false, string? protocol = null, string keyContext = "")
    {
        // Classification describes observed operations; completion and trust retain independent outcomes.
        using var document = JsonDocument.Parse(json,
            new JsonDocumentOptions { MaxDepth = DatabaseSource.MaximumJsonDepth });
        var crypto = document.RootElement;
        if (compact ? crypto.ValueKind != JsonValueKind.Array ||
            crypto.GetArrayLength() != PqcInsights.ProfileFields.Length : crypto.ValueKind != JsonValueKind.Object)
            throw new JsonException("Cryptographic evidence has an unsupported structure.");
        bool Value(JsonElement element, string name, out JsonElement value)
        {
            if (!compact || element.ValueKind != JsonValueKind.Array)
                return element.TryGetProperty(name, out value);
            var fields = element.GetArrayLength() == PqcInsights.ProfileFields.Length ?
                PqcInsights.ProfileFields : PqcInsights.EndpointFields;
            var index = Array.IndexOf(fields, name);
            value = index >= 0 && index < element.GetArrayLength() ? element[index] : default;
            return index >= 0 && index < element.GetArrayLength();
        }
        string Text(JsonElement element, string name) => Value(element, name, out var value) ? value.ToString() : "";
        int Number(JsonElement element, string name) => Value(element, name, out var value) &&
            int.TryParse(value.ToString(), out var number) ? number : -1;
        Transport = Text(crypto, "transport") is { Length: > 0 } transport ? transport : "TCP";
        Protocol = protocol ?? (Text(crypto, "protocol") is { Length: > 0 } reported ? reported : "TLS");
        if (Protocol is not ("TLS" or "DTLS"))
            ProtocolEvidence = crypto.Clone();
        if (!compact)
        {
            ObservationDetails.AssessApplication(this, crypto, json);
            if (crypto.TryGetProperty("server_identity", out var identity) && identity.ValueKind == JsonValueKind.Object)
                ServerIdentity = new(Text(identity, "key_status"), Text(identity, "key_sha256"),
                    Text(identity, "issuer_changed") == "True", long.TryParse(Text(identity, "expires_us"),
                        out var expires) ? expires : 0);
        }
        EvidenceSource = Text(crypto, "evidence_source") is { Length: > 0 } evidenceSource ? evidenceSource : "Packet";
        Exchange = keyExchange;
        if (!compact && KeyBits < 0)
            KeyBits = Text(crypto, "encryption") == "NULL" ? 0 : Number(crypto, "symmetric_key_bits");
        GroupId = Number(crypto, "selected_group_id");
        GroupStatus = Text(crypto, "group_standardization");
        RuleVersion = Text(crypto, "classification_rule_version") is { Length: > 0 } version ? version : "Not recorded";
        KeyClass = Text(crypto, "group_class");
        if (KeyClass.Length == 0 || KeyClass == "Not observed")
            KeyClass = keyExchange == "RSA" || keyExchange.Contains("Diffie-Hellman",
                StringComparison.OrdinalIgnoreCase) ?
                "Classical" : keyExchange == "PSK only" ? "PSK only" : "Not observed";
        var serverClasses = new List<string>();
        var clientClasses = new List<string>();
        var completions = new List<bool>();
        var verifications = new List<int>();
        var reportedCertificates = new List<string>();
        if (Value(crypto, "endpoint_confirmations", out var confirmations) &&
            confirmations.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
        {
            if (confirmations.ValueKind != JsonValueKind.Array)
                throw new JsonException("Endpoint confirmations must be a list of reports.");
            foreach (var report in confirmations.EnumerateArray())
            {
                reportedCertificates.Add(Text(report, "certificate_facts"));
                var success = Text(report, "success") switch
                {
                    "True" or "true" or "1" => true,
                    "False" or "false" or "0" => false,
                    _ => throw new JsonException("Endpoint completion outcome is unavailable.")
                };
                completions.Add(success);

                // A reported verification rejection remains evidence when the handshake cannot complete.
                var verification = Number(report, "peer_verified");
                if (success || verification == 0) verifications.Add(verification);
                if (!success)
                    continue;

                // Completion can be known without identifying which peer performed an authentication operation.
                var role = Text(report, "local_role");
                if (role is not ("Client" or "Server"))
                    continue;
                var client = role == "Client";
                foreach (var (local, classes, ids) in new[]
                {
                    (!client, serverClasses, ServerSignatureIds), (client, clientClasses, ClientSignatureIds)
                })
                {
                    var scheme = Number(report, local ? "local_handshake_signature_id" : "handshake_signature_id");
                    if (scheme >= 0)
                    {
                        ids.Add(scheme);
                        classes.Add(Text(report, local ? "local_authentication_class" : "authentication_class"));
                    }
                }
            }
        }
        Completion = completions.Contains(true) && completions.Contains(false) ? "Conflicting" :
            completions.Contains(true) ? "Completed" : completions.Contains(false) ? "Failed" : "Not confirmed";
        PeerVerification = verifications.Contains(1) && verifications.Contains(0) ? "Conflicting" :
            verifications.Contains(0) ? "Unverified" : verifications.Contains(1) &&
            verifications.All(value => value == 1) ?
            "Verified" : "Not reported";
        if (Tls is > 0 and < CryptoPolicy.Tls13Version)
        {
            foreach (var (name, classes, ids) in new[]
            {
                ("handshake_signature", serverClasses, ServerSignatureIds),
                ("client_handshake_signature", clientClasses, ClientSignatureIds)
            })
            {
                var signature = Text(crypto, name);
                if (signature.Length == 0)
                    continue;
                classes.Add(SignatureClass(signature));
                if (SignatureId(signature) is >= 0 and var id)
                    ids.Add(id);
            }
            if (serverClasses.Count == 0 && authentication is "RSA" or "ECDSA" or "DSS" or "DSA")
                serverClasses.Add("Classical");
        }
        ServerAuth = Classify(serverClasses);
        ClientAuth = Classify(clientClasses);
        if (serverClasses.Count == 0 && Text(crypto, "selected_psk_index") is not ("" or "-1" or "null"))
            ServerAuth = "PSK selected";
        foreach (var certificate in string.Join(',', reportedCertificates.Prepend(certificateFacts))
            .Split(',', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal))
        {
            var fields = certificate.Split('|');
            if (fields.Length == 5)
                Certificates.Add(new(fields[0], fields[1], fields[2], fields[3], fields[4]));
        }
        ChainSignatures = Classify(Certificates.Where(certificate => certificate.Role == "server")
            .Select(certificate => certificate.SignatureClass));
        CertificateKeys = Classify(Certificates.Where(certificate => certificate.Role == "server")
            .Select(certificate => certificate.KeyClass));

        // Explain missing key evidence separately from the classification used by policies.
        var keyEvidence = KeyClass switch
        {
            "Unknown" when GroupId >= 0 => "Unrecognized Group",
            "PSK only" => "PSK Only",
            "Not observed" when keyContext.Length > 0 => keyContext,
            "Unknown" or "Not observed" => "Not Observed",
            _ => KeyClass
        };
        var gap = keyEvidence switch
        {
            "Session Resumed" => "The resumed session did not expose the original key exchange",
            "Incomplete Handshake" => "The partial handshake did not reveal the selected key exchange",
            "PSK Only" => "The origin of the selected pre-shared key is unknown",
            "Unrecognized Group" => "The selected group has no known key classification",
            "Not Observed" => "Key establishment evidence is unavailable",
            _ => ""
        };
        if (gap.Length > 0)
            MissingEvidence.Add(gap);
        if (ServerAuth is "Unknown" or "Not observed" or "PSK selected")
            MissingEvidence.Add(Tls == CryptoPolicy.Tls13Version ? "Server authentication requires endpoint evidence" :
                "Server authentication was not established from observed messages");
        if (ChainSignatures is "Unknown" or "Not observed")
            MissingEvidence.Add("Server certificate signature evidence is absent or unsupported");
        if (Completion == "Not confirmed")
            MissingEvidence.Add("Handshake completion requires endpoint evidence");
        if (Text(crypto, "negotiation_history_truncated") is "True" or "true" or "1")
            MissingEvidence.Add("Negotiation history reached its inspection limit");
        if (EchOffered)
            MissingEvidence.Add("ECH may conceal the actual server name");
        CountKeys = [ReadinessRow.KeyEstablishment + ": " + keyEvidence,
            ReadinessRow.ServerAuth + ": " + ServerAuth,
            "Client authentication: " + ClientAuth,
            ReadinessRow.ChainSignatures + ": " + ChainSignatures,
            "Presented server certificate keys: " + CertificateKeys,
            ReadinessRow.Completion + ": " + Completion,
            "Peer verification: " + PeerVerification, "Group standardization: " +
                (GroupStatus.Length == 0 ? "Not recorded" : GroupStatus),
            "Evidence source: " + EvidenceSource,
            .. MissingEvidence.Select(missing => "Evidence gaps: " + missing)];
        return this;
    }

    private static string Classify(IEnumerable<string> values)
    {
        var classes = values.Distinct(StringComparer.Ordinal).ToArray();
        if (classes.Length == 0)
            return "Not observed";
        if (classes.Any(value => value is not ("Classical" or "Post-quantum")))
            return "Unknown";
        return classes.Length > 1 ? "Mixed classical/PQ" : classes[0];
    }

    private static readonly Dictionary<string, int> SignatureIds = new(StringComparer.OrdinalIgnoreCase)
    {
        ["rsa_pkcs1_sha1"] = 0x0201,
        ["dsa_sha1"] = 0x0202,
        ["ecdsa_sha1"] = 0x0203,
        ["rsa_pkcs1_sha256"] = 0x0401,
        ["dsa_sha256"] = 0x0402,
        ["ecdsa_secp256r1_sha256"] = 0x0403,
        ["rsa_pkcs1_sha384"] = 0x0501,
        ["ecdsa_secp384r1_sha384"] = 0x0503,
        ["rsa_pkcs1_sha512"] = 0x0601,
        ["ecdsa_secp521r1_sha512"] = 0x0603,
        ["rsa_pss_rsae_sha256"] = 0x0804,
        ["rsa_pss_rsae_sha384"] = 0x0805,
        ["rsa_pss_rsae_sha512"] = 0x0806,
        ["ed25519"] = 0x0807,
        ["ed448"] = 0x0808,
        ["rsa_pss_pss_sha256"] = 0x0809,
        ["rsa_pss_pss_sha384"] = 0x080a,
        ["rsa_pss_pss_sha512"] = 0x080b,
        ["mldsa44"] = 0x0904,
        ["mldsa65"] = 0x0905,
        ["mldsa87"] = 0x0906
    };
    private const int MinimumMlDsaSignatureId = 0x0904;
    private const int MaximumMlDsaSignatureId = 0x0906;
    private static int SignatureId(string name) => SignatureIds.GetValueOrDefault(name, -1);
    private static string SignatureClass(string name) =>
        SignatureId(name) is >= MinimumMlDsaSignatureId and <= MaximumMlDsaSignatureId ||
        name.StartsWith("slhdsa_", StringComparison.OrdinalIgnoreCase) ? "Post-quantum" :
        SignatureId(name) >= 0 ? "Classical" : "Unknown";
}

public sealed class ReadinessRow
{
    internal const string KeyEstablishment = "Key establishment";
    internal const string ServerAuth = "Server authentication";
    internal const string Completion = "Completion";
    public const string ChainSignatures = "Presented server-chain signatures";

    public string Key { get; set; } = "";
    public string Computer { get; set; } = "";
    public string Application { get; set; } = "";
    public string Peer { get; set; } = "";
    [System.Text.Json.Serialization.JsonIgnore]
    public string ServerName { get; set; } = "";
    public string Transport { get; set; } = "";
    public long Total { get; set; }
    public long FirstUs { get; set; } = long.MaxValue;
    public long LastUs { get; set; }
    public Dictionary<string, long> Counts { get; set; } = new(StringComparer.Ordinal);
    public long Count(string category, string value) => Counts.GetValueOrDefault(category + ": " + value);
    internal void Add(string category, string value, long count = 1)
    {
        var key = category + ": " + value;
        Counts[key] = Counts.GetValueOrDefault(key) + count;
    }
    public long PqKeys => Count(KeyEstablishment,
        "Hybrid post-quantum") + Count(KeyEstablishment, "Post-quantum");
    public long ClassicalKeys => Count(KeyEstablishment, "Classical");
    public long UnknownKeys => Total - PqKeys - ClassicalKeys;
    public IEnumerable<(string Reason, long Count)> UnknownKeyReasons()
    {
        if (UnknownKeys == 0)
            yield break;
        const string prefix = KeyEstablishment + ": ";
        foreach (var (key, count) in Counts)
            if (count > 0 && key.StartsWith(prefix, StringComparison.Ordinal) &&
                key[prefix.Length..] is not ("Classical" or "Hybrid post-quantum" or "Post-quantum"))
                yield return (key[prefix.Length..], count);
    }
    public long PqAuth => Count(ServerAuth, "Post-quantum");
    public long ClassicalAuth => Count(ServerAuth,
        "Classical") + Count(ServerAuth, "Mixed classical/PQ");
    public long UnknownAuth => Total - PqAuth - ClassicalAuth;
    public long Complete => Count(Completion, "Completed");
    public long Failures => Count(Completion, "Failed");
}

public sealed class PolicySummary
{
    public string Name { get; init; } = "";
    public long Applicable { get; set; }
    public long Pass { get; set; }
    public long Violations { get; set; }
    public long Insufficient { get; set; }
    public Dictionary<string, long> Issues { get; } = new(StringComparer.Ordinal);
    public List<PolicyExample> Examples { get; } = [];
}
public sealed record PolicyExample(long Id, string Computer,
    string Application, string Peer, string Status, string Reasons,
    string EndpointEventId = "", [property: System.Text.Json.Serialization.JsonIgnore] string ServerName = "")
{
    [System.Text.Json.Serialization.JsonIgnore] public string RunId { get; internal set; } = "";
    [System.Text.Json.Serialization.JsonIgnore] public long FlowId { get; internal set; }
}
public sealed record CoverageRow(string Computer, long Sessions, long Packets, long Losses, long Truncated,
    long InspectionLimits, long LastUpdatedUs, string Status);
public sealed record PqcSnapshot(string DatabaseId, long Revision, string ScopeKey, long FromUs, long ToUs,
    List<ReadinessRow> Rows, List<PolicySummary> Policies, List<CoverageRow> Coverage, List<string> RuleVersions)
{
    public long Total => Rows.Sum(row => row.Total);
    public long PolicyObservations { get; init; }
    public long FirstPolicyUs { get; init; } = long.MaxValue;
}

internal static class ObservationSql
{
    // Windows journals can retain the System PID without an accessible image. Preserve recorded identities.
    internal static string ProcessName(string owner) =>
        $"CASE WHEN {owner}_pid=4 AND {owner}_process='' AND {owner}_path='' THEN 'System' ELSE {owner}_process END";

    internal static readonly string SourceProcess = ProcessName("c.source");
    internal static readonly string DestinationProcess = ProcessName("c.destination");
    internal static readonly string ProcessColumns = $"{SourceProcess} AS source_process,c.source_path," +
        $"{DestinationProcess} AS destination_process,c.destination_path";

    internal static string Where(DatabaseSource source, Query query,
        DbCommand command, long since = 0, long until = long.MaxValue)
    {
        var filters = InvestigationSql.Conditions(source, query, command, since, until);
        if (query.Incomplete)
            filters.Add("c.state IN ('client_hello_only','server_hello_only','retry_only','dtls_cookie_only'," +
                "'ssh_identification','ssh_kex_offers','ssh_kex_selection','ssh_no_common_algorithm'," +
                "'wireguard_initiation'," +
                "'ike_sa_offers','openvpn_control','openvpn_tls_client_hello')");
        if (query.Search.Length > 0)
        {
            List<string> columns =
            [
                "c.sni", "c.source_address", "c.destination_address", SourceProcess, DestinationProcess,
                "s.computer_name", "c.source_account", "c.source_account_domain", "c.source_account_sid",
                "c.destination_account", "c.destination_account_domain", "c.destination_account_sid",
                "CONCAT(c.source_account_domain,'\\',c.source_account)",
                "CONCAT(c.destination_account_domain,'\\',c.destination_account)",
                "c.group_name", "c.cipher_name", "c.tls_name", "c.key_exchange",
                "c.authentication", "c.psk_mode", "c.encryption", "c.alert", "c.certificate_sha256", "c.state"
            ];
            if (DatabaseSource.HasServiceNames(command.Connection))
                columns.AddRange(["c.source_service_name", "c.destination_service_name"]);
            var jsonFields = new[] { "transport", "handshake_confirmation", "group_class", "http_host" };
            string Matches(string field) => source.TextMatch(command, field, "@pattern", query.Search);
            const string raw = "c.crypto_json";
            var document = source.SafeJson(raw);
            if (source.Provider != DatabaseProvider.Sqlite && !source.HasEvidenceColumns)
            {
                // An unescaped JSON value contains every literal substring present in its decoded text.
                var ascii = new string(query.Search.ToLowerInvariant().Select(value =>
                    value <= 127 ? value : '\0').ToArray()).Split('\0').MaxBy(part => part.Length)!;
                if (ascii.Length >= 3)
                {
                    var possible = source.TextMatch(command, raw, "@jsonPattern", ascii);
                    document = $"CASE WHEN {source.JsonHasEscapes(raw)} OR {possible} " +
                        $"THEN {document} ELSE '{{}}' END";
                }
            }
            var jsonValues = source.HasEvidenceColumns ? "" : source.Provider switch
            {
                DatabaseProvider.SqlServer => "(VALUES (1)) json_seed(value) OUTER APPLY " +
                    $"OPENJSON({document}) WITH (" + string.Join(',', jsonFields.Select(field =>
                        $"[{field}] NVARCHAR(MAX) '$.{field}'")) + ") evidence",
                DatabaseProvider.PostgreSql => $"JSONB_TO_RECORD(({document})::jsonb) AS evidence(" +
                    string.Join(',', jsonFields.Select(field => field + " TEXT")) + ")",
                _ => ""
            };
            var jsonMatches = jsonValues.Length > 0 ? "EXISTS (SELECT 1 FROM " + jsonValues + " WHERE " +
                string.Join(" OR ", jsonFields.Select(field => Matches(field == "transport" ?
                    "COALESCE(evidence.transport,'TCP')" : "evidence." + field))) + ")" :
                source.TextMatch(command, jsonFields.Select(field => field == "transport" ?
                    $"COALESCE({source.Evidence(field)},'TCP')" : source.Evidence(field)).ToArray(),
                    "@pattern", query.Search);
            filters.Add("(" + source.TextMatch(command, columns, "@pattern", query.Search) +
                " OR " + jsonMatches + " OR " +
                InvestigationSql.AnyHttpHost(source, Matches) + ")");
            DatabaseSource.AddParameter(command, "@pattern", "%" + InvestigationSql.Escape(query.Search) + "%");
        }
        return filters.Count == 0 ? "1=1" : string.Join(" AND ", filters);
    }
}

public static class PqcInsights
{
    public const int MaximumPolicyExamples = Database.PageSize;
    private const int MaximumPolicyResultCache = 8192;
    private const int MaximumEvidenceCache = 4096;
    private const int MaximumEvidenceCacheBytes = 8 * 1024 * 1024;
    private const int MaximumProfileBatch = 4096;
    private const int MaximumCertificateCacheEntries = 256;
    private const int MaximumCertificateFactCharacters = 65536;
    private const int CertificateCacheEntryOverheadBytes = 64;

    private static readonly string[] CertificateFields =
        ["public_key_oid", "signature_oid", "public_key_class", "certificate_signature_class"];
    public static readonly string[] Dimensions = ["Client application",
        "Server application", "Collector computer", "Server name"];
    // The collector's crypto_profile column lists these fields in this order.
    internal static readonly string[] ProfileFields = ["transport",
        "selected_group_id", "group_class", "group_standardization",
        "classification_rule_version", "selected_psk_index", "handshake_signature", "client_handshake_signature",
        "negotiation_history_truncated", "evidence_source", "endpoint_confirmations"];
    internal static readonly string[] EndpointFields = ["local_role",
        "success", "peer_verified", "handshake_signature_id",
        "authentication_class", "local_handshake_signature_id", "local_authentication_class", "certificate_facts"];

    private enum CertificateLookup { Direct, Cached, Catalog }

    public static string CertificateFacts(DatabaseSource source, bool cached = false) => CertificateFacts(source,
        cached ? CertificateLookup.Cached : CertificateLookup.Direct, out _);

    private static string CertificateFacts(DatabaseSource source, CertificateLookup lookup, out string catalog) =>
        $"(SELECT {CertificateAggregate(source, lookup, out var tables, out catalog)} FROM {tables} " +
        "WHERE l.run_id=c.run_id AND l.flow_id=c.flow_id)";

    private static string CertificateAggregate(DatabaseSource source, CertificateLookup lookup, out string tables,
        out string catalog)
    {
        var fields = CertificateFields;
        var key = source.Provider == DatabaseProvider.SqlServer ? "[key]" : "key";
        var atom = source.Provider switch
        {
            DatabaseProvider.SqlServer => "[value]",
            DatabaseProvider.PostgreSql => "(value#>>'{}')",
            _ => "atom"
        };
        var text = source.Provider switch
        {
            DatabaseProvider.SqlServer => "[type]=1",
            DatabaseProvider.PostgreSql => "json_typeof(value)='string'",
            _ => "type='text'"
        };
        var document = source.SafeJson("p.metadata_json");
        var entries = source.Provider switch
        {
            DatabaseProvider.SqlServer => $"OPENJSON({document})",
            DatabaseProvider.PostgreSql => $"json_each(({document})::json)",
            _ => $"json_each({document})"
        };

        // Decode every algorithm field in one pass, rejecting duplicate names and non-string facts.
        var values = fields.Select(field =>
            $"COALESCE(CASE WHEN COUNT(CASE WHEN {source.JsonKeyEquals(key, field)} THEN 1 END)=1 " +
            $"THEN MAX(CASE WHEN {source.JsonKeyEquals(key, field)} AND {text} THEN {atom} END) END,'')").ToArray();
        var value = "CONCAT(l.role,'|'," + string.Join(",'|',", source.Provider == DatabaseProvider.Sqlite ?
            values : fields.Select(field => "facts." + field)) + ")";
        var projection = string.Join(',', fields.Select((field, index) => values[index] + " AS " + field));
        tables = $"{source.Prefix}connection_certificates l JOIN " +
            $"{source.Prefix}certificates p ON p.sha256=l.sha256";
        catalog = "";
        if (source.Provider == DatabaseProvider.Sqlite)
        {
            var normalized = $"(SELECT CONCAT({string.Join(",'|',", values)}) FROM {entries})";
            if (lookup == CertificateLookup.Catalog)
            {
                // Repeated presentations in a full-journal assessment share one decoded certificate.
                catalog = $"certificate_algorithms AS MATERIALIZED (SELECT p.sha256,{normalized} AS facts " +
                    "FROM certificates p WHERE EXISTS (SELECT 1 FROM connection_certificates l " +
                    "WHERE l.sha256=p.sha256)),";
                tables = "connection_certificates l JOIN certificate_algorithms p ON p.sha256=l.sha256";
                value = "CONCAT(l.role,'|',p.facts)";
            }
            else if (lookup == CertificateLookup.Cached)
            {
                value = $"CONCAT(l.role,'|',CASE WHEN LENGTH(CAST(p.sha256 AS BLOB))={CryptoPolicy.Sha256HexLength} " +
                    "THEN COALESCE(cipherazzi_certificate_lookup(HEX(p.sha256))," +
                    $"cipherazzi_certificate_cache(HEX(p.sha256),{normalized})) ELSE {normalized} END)";
            }
            else
                value = $"(SELECT {value} FROM {entries})";
        }
        else
            tables += source.Provider == DatabaseProvider.SqlServer ?
                $" CROSS APPLY (SELECT {projection} FROM {entries}) facts" :
                $" CROSS JOIN LATERAL (SELECT {projection} FROM {entries}) facts";
        return source.Provider switch
        {
            DatabaseProvider.SqlServer =>
                $"STRING_AGG(CAST({value} AS NVARCHAR(MAX)),',') WITHIN GROUP (ORDER BY l.role,l.chain_index)",
            DatabaseProvider.PostgreSql => $"STRING_AGG({value},',' ORDER BY l.role,l.chain_index)",
            _ => $"GROUP_CONCAT({value},',')"
        };
    }

    internal static string SqliteCryptoProfile()
    {
        // The collector stores the profile fields as a column; keep only the endpoint report fields assessment reads.
        var endpoint = string.Join(',', EndpointFields.Select(field => $"'$.{field}'"));
        var reportsPath = "$[" + (ProfileFields.Length - 1) + "]";
        return $"(SELECT JSONB_SET(profile,'{reportsPath}',CASE WHEN " +
            $"JSON_TYPE(profile,'{reportsPath}') IN ('array','null') THEN (SELECT " +
            $"JSONB_GROUP_ARRAY(CASE WHEN report.type='object' THEN JSONB_EXTRACT(report.value,{endpoint}) END) " +
            $"FROM JSONB_EACH(profile,'{reportsPath}') report " +
            $"WHERE JSON_TYPE(profile,'{reportsPath}')='array') ELSE JSONB_ARRAY(NULL) END) FROM " +
            "(SELECT c.crypto_profile AS profile))";
    }

    private static (string Profile, string Join) PostgresCryptoProfile(DatabaseSource source)
    {
        var projected = ProfileFields[..^1];
        var maximumBytes = DatabaseSource.MaximumJsonEvidenceBytes;
        var schema = string.Join(',', projected.Select(field => field + " TEXT")) + ",endpoint_confirmations JSONB";
        var document = $"CASE WHEN octet_length(c.crypto_json)<={maximumBytes} THEN CASE WHEN " +
            "c.crypto_json ~ '^[[:space:]]*[{]' AND " +
            $"{source.PostgresInputValidator}(c.crypto_json,'jsonb') " +
            "THEN c.crypto_json::jsonb END END";
        var profileJoin = $" LEFT JOIN LATERAL (SELECT {document} AS evidence OFFSET 0) d ON true" +
            $" LEFT JOIN LATERAL JSONB_TO_RECORD(d.evidence) x({schema}) ON true";
        var endpointValues = string.Join(',', EndpointFields.Select(field => $"e.value->'{field}'"));
        var endpointArray = "CASE WHEN jsonb_typeof(x.endpoint_confirmations)='array' " +
            "THEN x.endpoint_confirmations WHEN x.endpoint_confirmations IS NULL OR " +
            "x.endpoint_confirmations='null'::jsonb THEN '[]'::jsonb ELSE '[null]'::jsonb END";
        var projectedReports = $"(SELECT JSON_AGG(JSON_BUILD_ARRAY({endpointValues}) ORDER BY e.ordinality) FROM " +
            $"JSONB_ARRAY_ELEMENTS({endpointArray}) WITH ORDINALITY e(value,ordinality))";
        var fieldsList = string.Join(',', projected.Select(field => $"x.{field}"));
        return ($"CASE WHEN d.evidence IS NOT NULL THEN JSON_BUILD_ARRAY({fieldsList}," +
            $"COALESCE({projectedReports},'[]'::json))::text END", profileJoin);
    }

    private static string SqlServerReadinessSql(string chains, string from, string where, string projection,
        string groupedColumns)
    {
        static string Schema(IEnumerable<string> fields) =>
            string.Join(',', fields.Select(field => $"[{field}] NVARCHAR(MAX) '$.{field}'"));
        static string ArrayFields(IEnumerable<string> fields, string alias) =>
            string.Join(",N',',", fields.Select(field => $"{alias}.[{field}]").Select(value =>
                $"CASE WHEN {value} IS NULL THEN N'null' ELSE CONCAT(N'\"',STRING_ESCAPE({value},'json'),N'\"') END"));
        const string whitespace = "NCHAR(9)+NCHAR(10)+NCHAR(13)+N' '";
        const string crypto = "c.crypto_json";
        var root = $"SUBSTRING({crypto},PATINDEX(N'%[^'+{whitespace}+N']%'," +
            $"{crypto} COLLATE Latin1_General_100_BIN2),1)";
        var input = $"CASE WHEN DATALENGTH({crypto})<={2 * DatabaseSource.MaximumJsonEvidenceBytes} THEN " +
            $"CASE WHEN {root}=N'{{' AND ISJSON({crypto})=1 THEN {crypto} END END";
        var fields = ProfileFields[..^1];
        var rootSchema = Schema(fields) +
            ",[endpoint_confirmations] NVARCHAR(MAX) '$.endpoint_confirmations' AS JSON," +
            "[report_scalar] NVARCHAR(MAX) '$.endpoint_confirmations'";

        // Stage bounded roots so report expansion and grouping each run once over the selected observations.
        return $"""
            {chains}
            SELECT c.id,c.first_us,c.last_us,{projection},
                CASE WHEN COALESCE(e.valid,CASE WHEN {input} IS NOT NULL THEN 1 END)=1 THEN
                    CONCAT(N'[',{ArrayFields(fields, "e")}) END AS base_profile,
                CASE WHEN e.endpoint_confirmations IS NULL THEN
                         CASE WHEN e.report_scalar IS NULL THEN N'[]' ELSE N'[null]' END
                     WHEN LEFT(TRIM({whitespace} FROM e.endpoint_confirmations),1)=N'[' THEN e.endpoint_confirmations
                     ELSE N'[null]' END AS reports
            INTO #cipherazzi_readiness_roots
            FROM {from}
            OUTER APPLY (SELECT TOP (1) x.*,1 AS valid FROM OPENJSON({input}) WITH ({rootSchema}) x) e
            WHERE {where};

            SELECT p.id,STRING_AGG(CONCAT(N'[',{ArrayFields(EndpointFields, "r")},N']'),',')
                WITHIN GROUP (ORDER BY CONVERT(int,j.[key])) AS reports
            INTO #cipherazzi_readiness_reports
            FROM #cipherazzi_readiness_roots p
            CROSS APPLY OPENJSON(p.reports) j
            OUTER APPLY (SELECT TOP (1) x.* FROM
                OPENJSON(CASE WHEN j.[type]=5 THEN j.value END) WITH ({Schema(EndpointFields)}) x) r
            GROUP BY p.id;

            WITH profiles AS
                (SELECT p.*,CASE WHEN p.base_profile IS NOT NULL THEN
                    CONCAT(p.base_profile,N',[',r.reports,N']]') END AS crypto_profile
                 FROM #cipherazzi_readiness_roots p LEFT JOIN #cipherazzi_readiness_reports r ON r.id=p.id)
            SELECT MIN(id),MIN(first_us),{groupedColumns},COUNT_BIG(*),MAX(last_us)
                FROM profiles GROUP BY {groupedColumns} OPTION (HASH GROUP);
            DROP TABLE #cipherazzi_readiness_reports,#cipherazzi_readiness_roots;
            """;
    }

    private sealed class Assessment(FlowEvidence flow, FlowEvidence evidence, int port)
    {
        public FlowEvidence Flow { get; } = flow;
        public FlowEvidence Evidence { get; } = evidence;
        public int Port { get; } = port;
        public long Count { get; set; }
        public long FirstUs { get; set; } = long.MaxValue;
        public long LastUs { get; set; }
    }

    public static PqcSnapshot Read(DatabaseSource source, Query query, long sinceUs, long untilUs, string dimension,
        IReadOnlyList<CryptoPolicy> policies, CancellationToken cancellation, bool includeReadiness = true, DbConnection? connection = null)
    {
        (sinceUs, untilUs) = InvestigationSql.Bounds(query, sinceUs, untilUs);
        if (!Dimensions.Contains(dimension) || policies.Count > PolicyEvaluator.MaximumPolicies)
            throw new ArgumentException(
                $"Choose a supported readiness dimension and at most {PolicyEvaluator.MaximumPolicies} policies.");
        var compiled = policies.Where(policy => policy.Enabled).Select(policy => new CompiledPolicy(policy)).ToArray();
        var readTls = includeReadiness || compiled.Any(policy => policy.Policy.Protocol == PolicyProtocol.Tls);
        var summaries = compiled.Select(policy => new PolicySummary { Name = policy.Policy.Name }).ToList();
        var assets = new Dictionary<string, ReadinessRow>(StringComparer.OrdinalIgnoreCase);
        var evidenceCache = new Dictionary<EvidenceKey, FlowEvidence>();
        var profiles = new Dictionary<ProfileKey, Assessment>();
        var rules = new HashSet<string>(StringComparer.Ordinal);
        var policyObservations = 0L;
        var firstPolicyUs = long.MaxValue;
        var policyResults = new Dictionary<(FlowEvidence Evidence, int Policy), PolicyResult>();
        using var owned = source.OpenIfNeeded(ref connection, cancellation);
        using var transaction = source.BeginRead(connection, cancellation);
        using var command = connection.ReadCommand(source.Provider == DatabaseProvider.Sqlite ?
            DatabaseSource.RemoteQueryTimeoutSeconds : DatabaseSource.RemoteLongTimeoutSeconds, transaction);
        var (databaseId, revision) = Database.ReadStamp(source, connection, transaction, cancellation);

        var scope = ObservationSql.Where(source, query, command, sinceUs, untilUs);
        var details = PolicyDetails(source, connection, compiled, readTls);

        // Coalesce equivalent evidence and scope before evaluating policies and updating histograms.
        void Assess(Assessment profile)
        {
            cancellation.ThrowIfCancellationRequested();
            var flow = profile.Flow with { FirstUs = profile.FirstUs };
            var observations = profile.Count;
            var lastUs = profile.LastUs;
            var client = flow.ClientPath.Length > 0 ? flow.ClientPath : flow.ClientProcess;
            var server = flow.ServerPath.Length > 0 ? flow.ServerPath : flow.ServerProcess;
            var endpoint = flow.EndpointPath.Length > 0 ? flow.EndpointPath : flow.EndpointProcess;
            var byApplication = dimension is "Client application" or "Server application";
            var application = dimension == "Server application" ? server : client;
            var attributed = endpoint.Length > 0 || (byApplication ? application.Length > 0 :
                client.Length > 0 || server.Length > 0);
            if (!byApplication)
                application = "";
            else if (dimension == "Client application" && application.Length == 0)
                application = endpoint;
            var peer = dimension == "Collector computer" ? "" :
                flow.ServerName + (profile.Port > 0 ? ":" + profile.Port : "");
            var key = string.Join('\u001f', flow.Computer, application, peer, flow.Transport);
            ReadinessRow? asset = null;
            if (includeReadiness && flow.Protocol is ("TLS" or "DTLS"))
            {
                rules.Add(flow.RuleVersion);
                if (!assets.TryGetValue(key, out asset))
                {
                    if (assets.Count >= MigrationBaseline.MaximumRows)
                        throw new InvalidDataException(
                            $"Readiness scope exceeds {MigrationBaseline.MaximumRows:N0} cohorts. " +
                            "Narrow the search or time window.");
                    asset = new ReadinessRow
                    {
                        Key = key,
                        Computer = flow.Computer,
                        Application = application.Length == 0 && byApplication ?
                            "Unattributed" : application,
                        Peer = peer,
                        ServerName = dimension == "Collector computer" ? "" : flow.ServerName,
                        Transport = flow.Transport
                    };
                    assets.Add(key, asset);
                }
                asset.Total += observations;
                asset.FirstUs = Math.Min(asset.FirstUs, flow.FirstUs);
                asset.LastUs = Math.Max(asset.LastUs, lastUs);
                foreach (var countKey in flow.CountKeys)
                    asset.Counts[countKey] = asset.Counts.GetValueOrDefault(countKey) + observations;
                asset.Add("Process attribution", attributed ? "Attributed" : "Unattributed", observations);
            }
            string? worstStatus = null;
            for (var index = 0; index < compiled.Length; ++index)
            {
                if (!compiled[index].Policy.Applies(flow))
                    continue;
                var policyKey = (profile.Evidence, index);
                if (!policyResults.TryGetValue(policyKey, out var result))
                {
                    if (policyResults.Count >= MaximumPolicyResultCache)
                        policyResults.Clear();
                    result = compiled[index].EvaluateApplicable(flow);
                    policyResults.Add(policyKey, result);
                }
                var summary = summaries[index];
                summary.Applicable += observations;
                if (result.Status == PolicyResult.Pass)
                    summary.Pass += observations;
                else if (result.Status == PolicyResult.Violation)
                    summary.Violations += observations;
                else
                    summary.Insufficient += observations;

                // A violation takes precedence over missing evidence, which takes precedence over a pass.
                if (worstStatus is null or PolicyResult.Pass || result.Status == PolicyResult.Violation)
                    worstStatus = result.Status;
                foreach (var issue in result.Issues)
                {
                    var issueKey = issue.Status + ": " + issue.Message;
                    summary.Issues[issueKey] = summary.Issues.GetValueOrDefault(issueKey) + observations;
                }
                if (result.Status != PolicyResult.Pass && summary.Examples.Count < MaximumPolicyExamples)
                    summary.Examples.Add(new(flow.Id, flow.Computer, application, peer, result.Status,
                        string.Join("; ", result.Issues.Select(issue => issue.Message)), flow.EndpointEventId,
                            flow.ServerName));
            }
            if (worstStatus is not null)
            {
                policyObservations += observations;
                firstPolicyUs = Math.Min(firstPolicyUs, flow.FirstUs);
            }
            asset?.Add("Policy results", worstStatus ?? "No applicable policy", observations);
        }
        void FlushProfiles()
        {
            foreach (var profile in profiles.Values)
                Assess(profile);
            profiles.Clear();
        }
        using var registration = cancellation.Register(command.Cancel);
        if (readTls && details != "1=1")
        {
            // TLS policies and certificate readiness apply to TLS and DTLS, including partial hellos.
            var where = scope +
                $" AND c.tls_name NOT IN ({PolicyEvaluator.NonTlsProtocolNamesSql})";
            if (details.Length > 0)
                where += $" AND NOT ({details})";
            var fields = new[] { "computer_name", "source_process",
                "source_path", "destination_process", "destination_path",
                "sni", "destination_address", "destination_port", "tls_version",
                "group_name", "key_exchange", "authentication",
                "crypto_profile", "certificate_facts", "ech_offered", "key_context", "cipher_id", "key_bits" };

            // Aggregate complete remote scans in one pass and use indexed certificate lookups for scoped reads.
            var local = source.Provider == DatabaseProvider.Sqlite;
            var sqlServer = source.Provider == DatabaseProvider.SqlServer;
            // In SQLite a limit keeps the profiles a streamed co-routine: each row's subqueries run once and
            // feed the grouping directly instead of filling a temporary table first.
            var streamed = local ? " LIMIT -1" : "";
            var selected = fields.Select(field => local && field == "crypto_profile" ? "JSON(crypto_profile)" : field);
            var (cryptoProfile, cryptoJoin) = sqlServer ? ("", "") : local ?
                (SqliteCryptoProfile(), "") : PostgresCryptoProfile(source);
            var aggregateChains = !local && scope == "1=1";
            var lookup = !local ? CertificateLookup.Direct :
                scope == "1=1" ? CertificateLookup.Catalog : CertificateLookup.Cached;
            string certificateFacts, chains;
            var chainJoin = "";
            if (aggregateChains)
            {
                certificateFacts = "chains.facts";
                var aggregate = CertificateAggregate(source, CertificateLookup.Direct, out var tables, out _);
                chains = $"""
                    chains AS (SELECT l.run_id,l.flow_id,{aggregate} AS facts FROM {tables}
                        GROUP BY l.run_id,l.flow_id),
                    """;
                var join = sqlServer ? "LEFT HASH JOIN" : "LEFT JOIN";
                chainJoin = $" {join} chains ON chains.run_id=c.run_id AND chains.flow_id=c.flow_id";
            }
            else
                certificateFacts = CertificateFacts(source, lookup, out chains);
            var from = ConnectionsWithSessions(source) + chainJoin + cryptoJoin;
            var observationColumns = $"s.computer_name,{ObservationSql.ProcessColumns}," +
                "c.sni,c.destination_address,c.destination_port,c.tls_version,c.group_name," +
                "c.key_exchange,c.authentication";

            var keyContext = KeyContextSql(source);
            var projection = $"{observationColumns},{certificateFacts} AS certificate_facts,c.ech_offered," +
                $"{keyContext} AS key_context,c.cipher_id," +
                "CASE WHEN c.encryption='NULL' THEN 0 ELSE c.key_bits END AS key_bits";
            var sqlChains = aggregateChains && sqlServer ? "WITH " + chains.TrimEnd(',') : "";
            var grouped = string.Join(',', fields);
            command.CommandText = sqlServer ? SqlServerReadinessSql(sqlChains, from, where, projection, grouped) : $"""
                WITH {chains} profiles AS
                    (SELECT c.id,c.first_us,c.last_us,{projection},{cryptoProfile} AS crypto_profile
                        FROM {from} WHERE {where}{streamed})
                SELECT MIN(id),MIN(first_us),{string.Join(',', selected)},COUNT(*),MAX(last_us)
                    FROM profiles GROUP BY {grouped}
                """;
            if (local)
                command.CommandText += " ORDER BY MIN(id)";

            // Cache native validation by fingerprint within this snapshot, retaining only bounded algorithm facts.
            var sqlite = lookup == CertificateLookup.Cached ?
                connection as Microsoft.Data.Sqlite.SqliteConnection : null;
            try
            {
                if (sqlite is not null)
                    RegisterCertificateCache(sqlite);
                long evidenceBytes = 0;
                using var reader = command.ExecuteReader(cancellation);
                while (reader.Read(cancellation))
                {
                    cancellation.ThrowIfCancellationRequested();
                    string Text(int ordinal) => reader.IsDBNull(ordinal) ? "" : reader.GetString(ordinal);
                    EvidenceKey evidenceKey = (Text(14), Text(15), Text(12), Text(13),
                        reader.IsDBNull(10) ? 0 : Convert.ToInt32(reader[10]), Convert.ToInt32(reader[16]) != 0,
                        Text(17), reader.IsDBNull(18) ? -1 : Convert.ToInt32(reader[18]),
                        reader.IsDBNull(19) ? -1 : Convert.ToInt32(reader[19]));
                    if (!evidenceCache.TryGetValue(evidenceKey, out var evidence))
                    {
                        var bytes = 2L * (evidenceKey.Json.Length + (long)evidenceKey.Certificates.Length +
                            evidenceKey.Exchange.Length + evidenceKey.Authentication.Length);
                        if (evidenceCache.Count >= MaximumEvidenceCache ||
                            !local && evidenceBytes + bytes > MaximumEvidenceCacheBytes)
                        {
                            FlushProfiles();
                            evidenceCache.Clear();
                            policyResults.Clear();
                            evidenceBytes = 0;
                        }
                        try
                        {
                            evidence = new FlowEvidence
                            {
                                Tls = evidenceKey.Tls, EchOffered = evidenceKey.Ech,
                                CipherId = evidenceKey.CipherId, KeyBits = evidenceKey.KeyBits
                            }
                                .Decode(evidenceKey.Json, evidenceKey.Certificates, evidenceKey.Exchange,
                                    evidenceKey.Authentication, compact: true, keyContext: evidenceKey.KeyContext);
                        }
                        catch (Exception error) when (error is JsonException or InvalidOperationException or
                            FormatException or OverflowException)
                        {
                            evidence = new FlowEvidence
                            {
                                Tls = evidenceKey.Tls,
                                EchOffered = evidenceKey.Ech,
                                EvidenceError = "Recorded cryptographic evidence could not be read"
                            }.Decode("{}", "", "", "");
                        }
                        if (local || bytes <= MaximumEvidenceCacheBytes)
                        {
                            evidenceCache.Add(evidenceKey, evidence);
                            evidenceBytes += bytes;
                        }
                    }
                    var sni = Text(7);
                    ProfileKey key = (Text(2), Text(3), Text(4), Text(5), Text(6),
                        sni.Length > 0 ? sni : Text(8), Convert.ToInt32(reader[9]), evidence);
                    if (!profiles.TryGetValue(key, out var profile))
                    {
                        if (profiles.Count >= MaximumProfileBatch)
                            FlushProfiles();
                        profile = new Assessment(evidence with
                        {
                            Id = Convert.ToInt64(reader[0]),
                            Computer = key.Computer,
                            ClientProcess = key.Client,
                            ClientPath = key.ClientPath,
                            ServerProcess = key.Server,
                            ServerPath = key.ServerPath,
                            ServerName = key.Peer,
                            GroupName = Text(11)
                        }, key.Evidence, key.Port);
                        profiles.Add(key, profile);
                    }
                    profile.Count += Convert.ToInt64(reader[20]);
                    profile.FirstUs = Math.Min(profile.FirstUs, Convert.ToInt64(reader[1]));
                    profile.LastUs = Math.Max(profile.LastUs, Convert.ToInt64(reader[21]));
                }
            }
            catch (DbException error) when (sqlServer && cancellation.IsCancellationRequested)
            {
                throw new OperationCanceledException("The readiness read was canceled.", error, cancellation);
            }
            finally
            {
                sqlite?.CreateFunction<string, string?>("cipherazzi_certificate_lookup", null);
                sqlite?.CreateFunction<string, string, string>("cipherazzi_certificate_cache", null);
            }
        }
        FlushProfiles();

        foreach (var profile in ReadAdditionalAssessments(source, command, query, sinceUs, untilUs, compiled,
            readTls, details, cancellation))
            Assess(profile);
        // Resolve representative IDs inside this snapshot. A pruned SQLite row ID can later be reused.
        var examples = summaries.SelectMany(summary => summary.Examples).Where(example =>
            example.EndpointEventId.Length == 0).ToLookup(example => example.Id);
        foreach (var batch in examples.Select(group => group.Key).Chunk(MaximumPolicyExamples))
        {
            command.Parameters.Clear();
            var ids = batch.Select(id => id.ToString(System.Globalization.CultureInfo.InvariantCulture));
            command.CommandText = $"SELECT id,run_id,flow_id FROM {source.Prefix}connections " +
                $"WHERE id IN ({string.Join(',', ids)})";
            using var reader = command.ExecuteReader(cancellation);
            while (reader.Read(cancellation))
                foreach (var example in examples[Convert.ToInt64(reader[0])])
                {
                    example.RunId = reader.GetString(1);
                    example.FlowId = Convert.ToInt64(reader[2]);
                }
        }
        var coverage = includeReadiness ? ReadCoverage(source, command, sinceUs, untilUs, cancellation) : [];
        transaction.Commit(cancellation);
        return new(databaseId, revision, query.ScopeKey + '\u001f' + dimension,
            sinceUs, untilUs, assets.Values.OrderByDescending(row => row.Total).ThenBy(row => row.Key).ToList(),
            summaries, coverage, rules.Order().ToList())
        { PolicyObservations = policyObservations, FirstPolicyUs = firstPolicyUs };
    }

    private static string ConnectionsWithSessions(DatabaseSource source)
    {
        // Read each connection once even when statistics underestimate the number of capture sessions.
        var join = source.Provider == DatabaseProvider.Sqlite ? "CROSS JOIN" : "JOIN";
        return $"{source.Prefix}connections c {join} {source.Prefix}capture_sessions s ON s.id=c.run_id";
    }

    private static void RegisterCertificateCache(Microsoft.Data.Sqlite.SqliteConnection sqlite)
    {
        var certificateCache = new Dictionary<string, string>(StringComparer.Ordinal);
        var certificateBytes = 0L;
        sqlite.CreateFunction<string, string?>("cipherazzi_certificate_lookup",
            key => certificateCache.GetValueOrDefault(key));
        sqlite.CreateFunction<string, string, string>("cipherazzi_certificate_cache", (key, facts) =>
        {
            if (certificateCache.TryGetValue(key, out var known))
                return known;
            var bytes = 2L * (key.Length + facts.Length) + CertificateCacheEntryOverheadBytes;
            if (facts.Length > MaximumCertificateFactCharacters || bytes > DatabaseSource.MaximumJsonEvidenceBytes)
                return facts;
            if (certificateCache.Count >= MaximumCertificateCacheEntries ||
                certificateBytes + bytes > DatabaseSource.MaximumJsonEvidenceBytes)
            {
                certificateCache.Clear();
                certificateBytes = 0;
            }
            certificateCache.Add(key, facts);
            certificateBytes += bytes;
            return facts;
        });
    }

    private static string KeyContextSql(DatabaseSource source)
    {
        // A selected PSK alone does not prove resumption. Check explicit session-ID evidence only for
        // observations without a named group, keeping full documents out of the profile grouping.
        var resumption = source.JsonValue(source.SafeJson("c.crypto_json"), "resumption");
        return $"""
            CASE WHEN c.state IN ('client_hello_only','retry_only','dtls_cookie_only') THEN 'Incomplete Handshake'
                WHEN (CASE WHEN c.group_name='' THEN {resumption} END) IN
                    ('Server echoed session ID; resumption selected',
                     'Server reported a session-ID hit; resumption selected')
                    THEN 'Session Resumed'
                WHEN c.state='server_hello_only' THEN 'Incomplete Handshake' ELSE '' END
            """;
    }

    private const int ApplicationBit = 1, IdentityBit = 2;

    // Partition observations between compact TLS assessment and full application or identity evidence.
    private static string PolicyDetails(DatabaseSource source, DbConnection connection, CompiledPolicy[] compiled,
        bool readTls)
    {
        var application = compiled.Any(policy => policy.Policy.Protocol == PolicyProtocol.Application);
        var identity = compiled.Any(policy => policy.Policy.Protocol == PolicyProtocol.Identity);
        var mask = (application ? ApplicationBit : 0) | (identity ? IdentityBit : 0);
        if (connection is Microsoft.Data.Sqlite.SqliteConnection sqlite)
        {
            if (mask == 0)
                return "";
            return RegisterPolicyFields(sqlite) ? $"(cipherazzi_policy_fields(c.crypto_json) & {mask})<>0" : "1=1";
        }
        if (mask == 0 && !readTls)
            return "";
        if (!source.HasEvidenceColumns)
            return "1=1";
        return mask == 0 ? "c.policy_fields IS NULL" :
            $"(c.policy_fields IS NULL OR (c.policy_fields & {mask})<>0)";
    }

    // Match public field names on SQLite's UTF-8 buffer before allocating strings or parsing entire documents.
    internal static bool RegisterPolicyFields(Microsoft.Data.Sqlite.SqliteConnection sqlite)
    {
        var result = SQLitePCL.raw.sqlite3_create_function(sqlite.Handle, "cipherazzi_policy_fields", 1,
            SQLitePCL.raw.SQLITE_DETERMINISTIC, null, static (context, _, arguments) =>
            {
                var bytes = SQLitePCL.raw.sqlite3_value_blob(arguments[0]);
                var flags = bytes.IndexOf("\"server_identity\""u8) >= 0 ? IdentityBit : 0;
                if (bytes.IndexOf("_observed\""u8) >= 0 || bytes.IndexOf("\"tds_"u8) >= 0 ||
                    bytes.IndexOf("\"rdp_"u8) >= 0 || bytes.IndexOf("\"ntlm_"u8) >= 0 ||
                    bytes.IndexOf("\"krb_"u8) >= 0 || bytes.IndexOf("\"ldap_"u8) >= 0 ||
                    bytes.IndexOf("\"smb_legacy_"u8) >= 0)
                    flags |= ApplicationBit;
                if (bytes.IndexOf("\\u"u8) >= 0)
                    flags |= ApplicationBit | IdentityBit;
                SQLitePCL.raw.sqlite3_result_int(context, flags);
            });
        return result == SQLitePCL.raw.SQLITE_OK;
    }

    private static IEnumerable<Assessment> ReadAdditionalAssessments(DatabaseSource source, DbCommand command,
        Query query, long sinceUs, long untilUs, CompiledPolicy[] compiled, bool readTls, string details,
        CancellationToken cancellation)
    {
        // Protocol policy observations remain outside the TLS readiness denominator.
        if (details.Length > 0 || compiled.Any(policy => policy.Policy.Protocol != PolicyProtocol.Tls))
        {
            command.Parameters.Clear();
            var protocols = compiled.Select(policy => policy.Policy.Protocol).Distinct()
                .Where(protocol => protocol is not (PolicyProtocol.Tls or PolicyProtocol.Identity or
                    PolicyProtocol.Application)).Select(protocol => protocol switch
                {
                    PolicyProtocol.Ssh => "SSH 2.0",
                    PolicyProtocol.Smb => "SMB",
                    PolicyProtocol.IkeV2 => "IKEv2",
                    PolicyProtocol.WireGuard => "WireGuard",
                    PolicyProtocol.OpenVpn => "OpenVPN",
                    _ => "LDAP"
                }).ToList();
            if (compiled.Any(policy => policy.Policy.Protocol == PolicyProtocol.Application))
                protocols.AddRange(["RDP", "TDS"]);
            var protocolWhere = ObservationSql.Where(source, query, command, sinceUs, untilUs);
            var predicates = new List<string>();
            if (protocols.Count > 0)
                predicates.Add($"c.tls_name IN ({string.Join(',', protocols.Select(name => "'" + name + "'"))})");
            if (details.Length > 0)
                predicates.Add(details);
            protocolWhere += $" AND ({string.Join(" OR ", predicates)})";
            command.CommandText = $"""
                SELECT c.id AS policy_observation_id,c.run_id,c.flow_id,c.first_us,c.last_us,
                s.computer_name AS computer,
                    {ObservationSql.ProcessColumns},c.sni,
                    c.destination_address,c.destination_port,c.tls_version,c.group_name,c.key_exchange,c.authentication,
                    c.cipher_id,c.key_bits,c.encryption,
                    c.ech_offered AS policy_ech_offered,c.tls_name AS policy_protocol,
                    {(details.Length > 0 && readTls ? CertificateFacts(source) : "''")} AS policy_certificate_facts,
                    c.crypto_json AS metadata_json,
                    {(details.Length > 0 && readTls ? KeyContextSql(source) : "''")} AS key_context
                FROM {ConnectionsWithSessions(source)}
                WHERE {protocolWhere}
                """;
            using var reader = command.ExecuteReader(cancellation);
            while (reader.Read(cancellation))
            {
                cancellation.ThrowIfCancellationRequested();
                var flow = PolicyEvaluator.ConnectionEvidence(reader, reader.GetString(reader.GetOrdinal("computer")),
                    reader.GetString(reader.GetOrdinal("key_context")));
                yield return new Assessment(flow, flow, Convert.ToInt32(reader["destination_port"]))
                {
                    Count = 1,
                    FirstUs = flow.FirstUs,
                    LastUs = Convert.ToInt64(reader["last_us"])
                };
            }
        }

        // Count unassociated endpoint reports once, retaining their provenance and unknown fields.
        if (!readTls && !compiled.Any(policy => policy.Policy.Protocol is
            PolicyProtocol.WireGuard or PolicyProtocol.IkeV2 or PolicyProtocol.OpenVpn))
            yield break;
        command.Parameters.Clear();
        var endpointWhere = InvestigationSql.EndpointWhere(source, query, command, sinceUs, untilUs,
            operationTime: true);
        foreach (var (flow, protocol) in PolicyEvaluator.UnassociatedEndpoints(source, command, endpointWhere,
            cancellation))
        {
            var firstUs = flow.FirstUs;
            if (firstUs < sinceUs || firstUs > untilUs || query.Incomplete ||
                query.Protocol.Length > 0 && query.Protocol != protocol)
                continue;
            yield return new Assessment(flow, flow, flow.ServerPort)
            {
                Count = 1,
                FirstUs = firstUs,
                LastUs = flow.LastUs
            };
        }
    }

    public static List<CoverageRow> ReadCoverage(DatabaseSource source, Query query, long sinceUs, long untilUs,
        CancellationToken cancellation, DbConnection? connection = null)
    {
        (sinceUs, untilUs) = InvestigationSql.Bounds(query, sinceUs, untilUs);
        using var owned = source.OpenIfNeeded(ref connection, cancellation);
        using var command = connection.ReadCommand(source.QuickTimeoutSeconds);
        return ReadCoverage(source, command, sinceUs, untilUs, cancellation);
    }

    private static List<CoverageRow> ReadCoverage(DatabaseSource source, DbCommand command,
        long sinceUs, long untilUs, CancellationToken cancellation)
    {
        command.Parameters.Clear();
        command.CommandText = $"""
            SELECT computer_name,COUNT(*),SUM(packets),
            SUM(capture_lost+queue_lost+storage_lost+process_events_lost+telemetry_lost),
                SUM(truncated),SUM(flow_limit+reassembly_limit),MAX(updated_us)
            FROM {source.Prefix}capture_sessions WHERE started_us<=@until AND (stopped_us IS NULL OR stopped_us>=@since)
            GROUP BY computer_name
            """;
        DatabaseSource.AddParameter(command, "@since", sinceUs);
        DatabaseSource.AddParameter(command, "@until", untilUs);
        var coverage = new List<CoverageRow>();
        using var registration = cancellation.Register(command.Cancel);
        using (var reader = command.ExecuteReader(cancellation))
        {
            while (reader.Read(cancellation))
                coverage.Add(new(reader.GetString(0), Convert.ToInt64(reader[1]), Convert.ToInt64(reader[2]),
                    Convert.ToInt64(reader[3]), Convert.ToInt64(reader[4]), Convert.ToInt64(reader[5]),
                    Convert.ToInt64(reader[6]), "Session totals; not apportioned to filters"));
        }
        return coverage;
    }
}

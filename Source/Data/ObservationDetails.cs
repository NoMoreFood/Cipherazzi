using System.Globalization;
using System.Text.Json;

namespace Cipherazzi.Data;

public sealed record ObservationProperty(string Category, string Name, string Value, string Evidence = "");

public static class EvidenceLabels
{
    public const string NotObserved = "Not Observed";
    public const string Unknown = "Unknown";
    public const string NotPresent = "Not Present";
    public const string Hidden = "Hidden (Encrypted)";
    public const string NotApplicable = "Not Applicable";

    // Translate recorded evidence states at the presentation boundary without changing the journal.
    public static string Format(string? value) => value switch
    {
        null or "" or "Not observed" or "Not recorded" or "Not reported" => NotObserved,
        "Not present" => NotPresent,
        "Not applicable" => NotApplicable,
        "Encrypted; unknown" => Hidden,
        _ => value
    };

    public static bool CanSearch(string label) =>
        label is not ("" or NotObserved or NotPresent or NotApplicable or Hidden);
}

public sealed record FindingPolicy(int MinimumTls = CryptoPolicy.Tls12Version, int MinimumDhBits = 2048,
    bool WarnMissingEms = true);

public static class ObservationDetails
{
    private const uint QuicV2Version = 0x6b3343cf;
    private const byte TdsEncryptionMask = 0x7f;
    private const uint RdpProtocolTls = 1;
    private const uint RdpProtocolHybrid = 2;
    private const uint RdpProtocolRdsTls = 4;
    private const uint RdpProtocolHybridEx = 8;
    private const uint RdpProtocolRdsAad = 16;
    private const uint RdpKnownProtocolMask = RdpProtocolTls | RdpProtocolHybrid | RdpProtocolRdsTls |
        RdpProtocolHybridEx | RdpProtocolRdsAad;
    private static readonly uint[] RdpProtocolFlags =
        [RdpProtocolTls, RdpProtocolHybrid, RdpProtocolRdsTls, RdpProtocolHybridEx, RdpProtocolRdsAad];
    private static readonly (string Column, string Field, string Finding)[] CleartextAuth =
    [
        ("RedisLogin", "redis_auth_observed", "Redis authentication sent in clear"),
        ("MqttLogin", "mqtt_password_field_observed", "MQTT password field sent in clear"),
        ("HttpBasic", "http_basic_auth_observed", "HTTP Basic credentials sent in clear"),
        ("PostgresqlPassword", "postgresql_cleartext_password_observed", "Plaintext PostgreSQL password observed"),
        ("MysqlPassword", "mysql_cleartext_password_observed", "Plaintext MySQL password observed"),
        ("HttpNtlm", "http_ntlm_auth_observed", "HTTP NTLM authentication sent in clear"),
        ("HttpNegotiate", "http_negotiate_auth_observed", "HTTP Negotiate authentication sent in clear"),
    ];
    private static readonly (string Column, string Finding)[] CleartextLogins =
    [
        ("SmtpLogin", "SMTP login sent in clear"), ("ImapLogin", "IMAP login sent in clear"),
        ("Pop3Login", "POP3 login sent in clear"), ("FtpLogin", "FTP login sent in clear")
    ];

    internal sealed class FieldIndex
    {
        private readonly Dictionary<string, JsonElement> fields = new(StringComparer.Ordinal);
        private readonly List<string> names = [];
        private readonly Dictionary<string, string> previousText = new(StringComparer.Ordinal);

        public JsonElement this[string name] => fields.GetValueOrDefault(name);

        public string Text(string name)
        {
            var value = this[name];
            if (value.ValueKind != JsonValueKind.String)
                return Value(value);
            if (previousText.TryGetValue(name, out var previous) && value.ValueEquals(previous))
                return previous;
            return previousText[name] = value.GetString()!;
        }

        public void Read(JsonElement root)
        {
            // Consecutive observations commonly have the same keys in the same order.
            fields.Clear();
            var index = 0;
            foreach (var field in root.EnumerateObject())
            {
                if (index == names.Count)
                    names.Add(field.Name);
                else if (!field.NameEquals(names[index]))
                    names[index] = field.Name;
                fields[names[index++]] = field.Value;
            }
            names.RemoveRange(index, names.Count - index);
        }
    }

    public static ConnectionRow Enrich(ConnectionRow row, Func<string, string> text, FindingPolicy? policy = null) =>
        Enrich(row, text, policy ?? new FindingPolicy(), new FieldIndex());

    internal static ConnectionRow Enrich(ConnectionRow row, Func<string, string> text, FindingPolicy policy,
        FieldIndex fields)
    {
        var encoded = text("crypto_json");
        try
        {
            return Decode(row, text, policy, fields, encoded);
        }
        catch (Exception error) when (InvalidEvidence(error))
        {
            // Preserve the SQL observation without inferring any facts from damaged metadata.
            return row with
            {
                Values = new()
                {
                    ["Computer"] = text("computer_name"), ["Time"] = row.Time, ["Process"] = row.Process,
                    ["Source"] = row.Source, ["Destination"] = row.Destination, ["State"] = row.State,
                    ["Peer"] = row.Sni.Length == 0 ? row.Destination : row.Sni, ["Sni"] = row.Sni,
                    ["Tls"] = row.Tls, ["Cipher"] = row.Cipher, ["Evidence"] = Unavailable,
                    ["Findings"] = Unavailable, ["Run"] = text("run_id"), ["Flow"] = text("flow_id")
                },
                Properties = [new("Evidence", "Read Status", Unavailable)],
                Certificates = []
            };
        }
    }

    private const string Unavailable = "Recorded metadata could not be read";
    private static bool InvalidEvidence(Exception error) => error is JsonException or InvalidOperationException or
        FormatException or OverflowException or KeyNotFoundException;

    private static ConnectionRow Decode(ConnectionRow row, Func<string, string> text, FindingPolicy policy,
        FieldIndex fields, string encoded)
    {
        // A UTF-16 code unit encodes to at most three UTF-8 bytes, so most rows need no second scan.
        if (encoded.Length > DatabaseSource.MaximumJsonEvidenceBytes / 3 &&
            System.Text.Encoding.UTF8.GetByteCount(encoded) > DatabaseSource.MaximumJsonEvidenceBytes)
            throw new JsonException(Unavailable);
        using var document = JsonDocument.Parse(encoded);
        var crypto = document.RootElement;

        // Index the shared document once for the row's many optional display fields.
        fields.Read(crypto);
        string Json(string name) => fields.Text(name);
        var protocol = Json("protocol") is { Length: > 0 } observedProtocol ? observedProtocol : "TLS";
        var tls13 = row.Tls is "TLS 1.3" or "DTLS 1.3";
        var endpointEvidence = Confirmations(fields["endpoint_confirmations"]);
        // Keep the grid, findings and SQL values independent of both the reader and the JSON decoder.
        var values = new Dictionary<string, string>(79)
        {
            ["Protocol"] = protocol,
            ["Transport"] = Json("transport") is { Length: > 0 } transport ? transport : "TCP",
            ["Time"] = row.Time,
            ["Source"] = row.Source,
            ["Destination"] = row.Destination,
            ["Peer"] = row.Sni.Length == 0 ?
                protocol == "HTTP" && Json("http_host").Length > 0 ? Json("http_host") : row.Destination : row.Sni,
            ["Tls"] = row.Tls,
            ["Cipher"] = row.Cipher,
            ["Sni"] = row.Sni,
            ["Process"] = row.Process,
            ["State"] = row.State,
            ["Group"] = text("group_name"),
            ["GroupClass"] = Json("group_class"),
            ["KeyExchange"] = text("key_exchange"),
            ["Encryption"] = text("encryption"),
            ["KeyBits"] = text("key_bits"),
            ["Hash"] = text("hash_name"),
            ["Authentication"] = text("authentication"),
            ["Psk"] = text("psk_mode"),
            ["Ems"] = tls13 ? EvidenceLabels.NotApplicable : Flag(Json("ems_selected")),
            ["Compression"] = Json("compression_method") == "0" ? "None" : Json("compression_method"),
            ["Certificate"] = text("certificate_sha256"),
            ["OfferedCiphers"] = text("offered_ciphers"),
            ["OfferedVersions"] = text("offered_versions"),
            ["OfferedAlpn"] = text("offered_alpn"),
            ["SelectedAlpn"] = text("selected_alpn"),
            ["Ech"] = text("ech_offered") == "1" ? "Outer Hello; ECH Offered / Possibly GREASE" :
                EvidenceLabels.NotObserved,
            ["Confirmation"] = Json("handshake_confirmation"),
            ["DhBits"] = Json("dh_parameter_bits"),
            ["Retry"] = text("retry_seen") == "1" ? "Observed" : EvidenceLabels.NotObserved,
            ["Alert"] = text("alert"),
            ["AlertLevel"] = Json("alert_level") switch
            {
                "1" => "Warning", "2" => "Fatal", "" => "", _ => EvidenceLabels.Unknown
            },
            ["Ended"] = At(text("ended_us")),
            ["Termination"] = text("close_reason"),
            ["SourcePid"] = text("source_pid"),
            ["ClientProcess"] = text("source_process_name"),
            ["ProcessPath"] = text("source_path"),
            ["ProcessEvidence"] = text("source_evidence"),
            ["DestinationPid"] = text("destination_pid"),
            ["Computer"] = text("computer_name"),
            ["ClientOwner"] = Account("source"),
            ["ServerOwner"] = Account("destination"),
            ["ClientServiceName"] = text("source_service_name"),
            ["ServerServiceName"] = text("destination_service_name"),
            ["ClientAccount"] = text("source_account"),
            ["ClientDomain"] = text("source_account_domain"),
            ["ClientSid"] = text("source_account_sid"),
            ["ServerAccount"] = text("destination_account"),
            ["ServerDomain"] = text("destination_account_domain"),
            ["ServerSid"] = text("destination_account_sid"),
            ["ServerProcess"] = text("destination_process_name"),
            ["ServerPath"] = text("destination_path"),
            ["ServerProcessEvidence"] = text("destination_evidence"),
            ["Note"] = text("detail"),
            ["Run"] = text("run_id"),
            ["Flow"] = text("flow_id"),
            ["TlsNumber"] = text("tls_version")
        };
        string Account(string side)
        {
            var account = text(side + "_account");
            if (account.Length == 0)
                return text(side + "_account_sid") is { Length: > 0 } sid ? sid + " (Name Unavailable)" : "";
            var domain = text(side + "_account_domain");
            return domain.Length == 0 ? account : domain + "\\" + account;
        }
        values["HelloLatency"] = double.TryParse(text("hello_latency_us"), CultureInfo.InvariantCulture,
            out var microseconds) ?
            DatabaseSource.DurationMilliseconds(microseconds).ToString("N3", CultureInfo.CurrentCulture) + " ms" : "";

        AuthenticationValues(crypto, fields, encoded, values);
        values["Findings"] = string.Join("; ", Findings(values, policy));

        // Keep certificate presentation order and allocate references only for observed chains.
        List<string>? certificates = null;
        void AddChain(JsonElement evidence, string field, string role)
        {
            if (!evidence.TryGetProperty(field, out var chain))
                return;
            var position = 0;
            foreach (var hash in chain.EnumerateArray())
                (certificates ??= []).Add($"{role} {++position}|{hash}");
        }
        AddChain(crypto, "server_certificates", "Server");
        AddChain(crypto, "client_certificates", "Client");
        foreach (var evidence in endpointEvidence)
        {
            AddChain(evidence, "server_certificates", "Endpoint Server");
            AddChain(evidence, "client_certificates", "Endpoint Client");
        }

        return WithDetails(row, values, encoded, certificates?.Distinct().ToArray() ?? []);
    }

    private static ConnectionRow WithDetails(ConnectionRow row, Dictionary<string, string> summary, string encoded,
        string[] certificates)
    {
        // Only a requested optional column or the inspector needs full protocol formatting.
        var expanded = new Lazy<Dictionary<string, string>>(() =>
        {
            try { return Expand(summary, encoded); }
            catch (Exception error) when (InvalidEvidence(error))
            {
                return new(summary) { ["Evidence"] = Unavailable };
            }
        });
        return row with
        {
            Values = summary,
            ExpandedValues = expanded,
            PropertyFactory = () =>
            {
                try { return BuildProperties(expanded.Value, encoded); }
                catch (Exception error) when (InvalidEvidence(error))
                {
                    return [new("Evidence", "Read Status", Unavailable)];
                }
            },
            Certificates = certificates
        };
    }

    private static Dictionary<string, string> Expand(Dictionary<string, string> summary, string encoded)
    {
        using var document = JsonDocument.Parse(encoded);
        var crypto = document.RootElement;
        string Json(string name) => Value(crypto, name);
        var tls13 = summary["Tls"] is "TLS 1.3" or "DTLS 1.3";
        var endpointEvidence = Confirmations(crypto.TryGetProperty("endpoint_confirmations", out var list) ?
            list : default);
        string EndpointValues(string field) => endpointEvidence.Length switch
        {
            0 => "",
            1 => Value(endpointEvidence[0], field),
            _ => string.Join(", ", endpointEvidence.Select(value => Value(value, field))
                .Where(value => value.Length > 0).Distinct())
        };
        return new(summary)
        {
            ["Classification"] = Json("classification"),
            ["SampleBytes"] = Json("sample_bytes"),
            ["SampleEntropy"] = double.TryParse(Json("sample_entropy"),
                CultureInfo.InvariantCulture, out var entropy) ?
                entropy.ToString("F3", CultureInfo.CurrentCulture) : "",
            ["SampleDirection"] = Json("sample_direction"),
            ["ClassificationLimit"] = Json("classification_limit"),
            ["SshSelectionEvidence"] = Json("ssh_selection_evidence"),
            ["SshVisibility"] = Json("ssh_visibility"),
            ["QuicVersion"] = Json("quic_version") switch
            {
                "1" => "v1",
                var value when value == QuicV2Version.ToString(CultureInfo.InvariantCulture) => "v2",
                _ when Json("quic_draft") is { Length: > 0 } draft => $"Draft {draft}",
                var value => value
            },
            ["QuicOriginalId"] = Json("quic_original_dcid"),
            ["QuicClientId"] = Json("quic_client_scid"),
            ["QuicServerId"] = Json("quic_server_scid"),
            ["QuicVisibility"] = Json("quic_visibility"),
            ["QuicPathEvidence"] = Json("quic_path_evidence"),
            ["QuicPathsDropped"] = Json("quic_paths_dropped"),
            ["DtlsCookie"] = Json("dtls_cookie_exchange") == "True" ? "Observed" : EvidenceLabels.NotObserved,
            ["DtlsVisibility"] = Json("dtls_visibility"),
            ["QuicRetry"] = Json("quic_retry") == "True" ? "Observed" : EvidenceLabels.NotObserved,
            ["EndpointProvider"] = EndpointValues("provider"),
            ["EndpointSignature"] = EndpointValues("handshake_signature"),
            ["EndpointRawAlgorithm"] = EndpointValues("algorithm"),
            ["EndpointRawMode"] = EndpointValues("mode"),
            ["EndpointRawKeyBits"] = EndpointValues("key_bits"),
            ["EndpointAuthClass"] = EndpointValues("authentication_class"),
            ["EndpointLocalSignature"] = EndpointValues("local_handshake_signature"),
            ["EndpointLocalAuthClass"] = EndpointValues("local_authentication_class"),
            ["EndpointAlpn"] = EndpointValues("selected_alpn"),
            ["EndpointPeerVerification"] = string.Join(", ", endpointEvidence.Select(value =>
                Value(value, "peer_verified") switch
                {
                    "1" => "Reported Verified",
                    "0" => "Reported Unverified",
                    _ => EvidenceLabels.NotObserved
                }).Distinct()),
            ["GroupStatus"] = Json("group_standardization"),
            ["GroupComponents"] = Json("group_components"),
            ["GroupReference"] = Json("group_reference"),
            ["ClassificationRules"] = Json("classification_rule_version"),
            ["NegotiationStages"] = crypto.TryGetProperty("negotiation_stages", out var stages) &&
                stages.ValueKind == JsonValueKind.Array ? stages.GetArrayLength().ToString() : "",
            ["NegotiationDropped"] = Json("negotiation_stages_dropped"),
            ["NegotiationTruncated"] = Json("negotiation_history_truncated") switch
            {
                "True" => "Yes",
                "False" => "No",
                _ => EvidenceLabels.NotObserved
            },
            ["Mode"] = Json("encryption_mode"),
            ["RecordMac"] = Json("record_mac"),
            ["PrfHash"] = Json("prf_hash"),
            ["HkdfHash"] = Json("hkdf_hash"),
            ["Signature"] = Json("handshake_signature"),
            ["ClientSignature"] = Json("client_handshake_signature"),
            ["PskIndex"] = Json("selected_psk_index"),
            ["PskOffers"] = Json("psk_offers"),
            ["PskModes"] = Json("offered_psk_modes"),
            ["EarlyData"] = Flag(Json("early_data_offered")),
            ["EarlyAccepted"] = Json("early_data_accepted"),
            ["EmsOffered"] = Flag(Json("ems_offered")),
            ["Renegotiation"] = tls13 ? EvidenceLabels.NotApplicable :
                Flag(Json("secure_renegotiation")),
            ["Ticket"] = Flag(Json("session_ticket_offered")),
            ["Downgrade"] = Json("downgrade_marker"),
            ["Resumption"] = Json("resumption"),
            ["ClientAuth"] = Json("client_authentication"),
            ["CertificateVisibility"] = Json("certificate_visibility"),
            ["OfferedGroups"] = Json("offered_groups"),
            ["OfferedSignatures"] = Json("offered_signatures"),
            ["OfferedCertificateSignatures"] = Json("offered_certificate_signatures"),
            ["OfferedKeyShares"] = Json("offered_key_shares"),
            ["ClientExtensions"] = Json("client_extensions"),
            ["ServerExtensions"] = Json("server_extensions"),
            ["Visibility"] = Json("client_hello_visibility"),
            ["Evidence"] = Json("evidence_source") + (endpointEvidence.Length > 0 ? " + Endpoint Adapter" : ""),
            ["ClientHello"] = At(Json("client_hello_us")),
            ["ServerHello"] = At(Json("server_hello_us")),
            ["RetryTime"] = At(Json("retry_us")),
            ["RetryGroup"] = Json("retry_group"),
            ["AlertSide"] = Json("alert_sender"),
            ["AlertTime"] = At(Json("alert_us")),
        };
    }

    private static JsonElement[] Confirmations(JsonElement value) =>
        value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().ToArray() : [];

    private static string Flag(string value) =>
        value switch { "1" => "Observed", "0" => EvidenceLabels.NotPresent, _ => EvidenceLabels.NotObserved };

    private static string Value(JsonElement element, string name) =>
        Value(element.TryGetProperty(name, out var value) ? value : default);

    private static string Value(JsonElement value)
    {
        if (value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
            return "";
        return value.ValueKind == JsonValueKind.Array ?
            string.Join(", ", value.EnumerateArray().Select(item => item.ToString())) : value.ToString();
    }

    private static string At(string value) => !long.TryParse(value, out var timestamp) || timestamp == 0 ?
        EvidenceLabels.NotObserved : timestamp is < DatabaseSource.MinimumTimeUs or > DatabaseSource.MaximumTimeUs ?
        "Invalid Timestamp" : DatabaseSource.FromUnixMicroseconds(timestamp).ToLocalTime()
            .ToString("yyyy-MM-dd HH:mm:ss.fff zzz");

    private static List<ObservationProperty> BuildProperties(Dictionary<string, string> values, string encoded)
    {
        // Expand negotiation and endpoint properties only for the observation being inspected.
        using var document = JsonDocument.Parse(encoded);
        var crypto = document.RootElement;
        var stages = crypto.TryGetProperty("negotiation_stages", out var history) ? history : default;
        var endpointEvidence = Confirmations(crypto.TryGetProperty("endpoint_confirmations", out var list) ?
            list : default);
        var properties = new List<ObservationProperty>();
        void AddObject(string category, JsonElement obj, string evidence)
        {
            foreach (var field in obj.EnumerateObject())
                properties.Add(new(category, Insights.Label(field.Name), field.Value.ToString(), evidence));
        }

        var protocol = values.GetValueOrDefault("Protocol", "TLS");
        foreach (var definition in ColumnDefinitions.All)
        {
            if (!definition.AppliesTo(values))
                continue;
            var category = protocol == "HTTP" && definition.Name == "Encryption" ? "HTTP" :
                protocol == "SSH" && definition.Category == "Server Selection" ?
                "SSH Negotiation" : definition.Category;
            var caption = protocol == "HTTP" && definition.Name == "Encryption" ? "Protection" :
                protocol == "SSH" ? definition.Name switch
                {
                    "Cipher" => "Cipher",
                    "Authentication" => "Host-Key Algorithm",
                    _ => definition.Caption
                } : definition.Caption;
            properties.Add(new(category, caption, definition.Display(values),
                protocol == "SSH" && definition.Name == "KeyExchange" ? Value(crypto, "ssh_selection_evidence") :
                    definition.Description));
        }

        if (values.GetValueOrDefault("Protocol") == "DTLS")
        {
            string Profile(int number) => $"0x{number:X4} (" + (number switch
            {
                1 => "SRTP_AES128_CM_HMAC_SHA1_80",
                2 => "SRTP_AES128_CM_HMAC_SHA1_32",
                5 => "SRTP_NULL_HMAC_SHA1_80",
                6 => "SRTP_NULL_HMAC_SHA1_32",
                7 => "SRTP_AEAD_AES_128_GCM",
                8 => "SRTP_AEAD_AES_256_GCM",
                _ => "Unknown Profile"
            }) + ")";
            if (crypto.TryGetProperty("srtp_offered_profiles", out var profiles) &&
                profiles.ValueKind == JsonValueKind.Array && profiles.GetArrayLength() > 0)
                properties.Add(new("DTLS-SRTP", "Offered Profiles",
                    string.Join(", ", profiles.EnumerateArray().Select(profile => Profile(profile.GetInt32()))),
                    "Client offers do not establish a selected protection profile or media use."));
            if (crypto.TryGetProperty("srtp_selected_profile", out var selected) &&
                selected.ValueKind == JsonValueKind.Number)
                properties.Add(new("DTLS-SRTP", "Server-Selected Profile", Profile(selected.GetInt32()),
                    "Visible server selection; authentication and media use are not established."));
        }

        // Compare visible public identities within the retained journal, independently of trust verification.
        if (crypto.TryGetProperty("server_identity", out var identity) && identity.ValueKind == JsonValueKind.Object)
            foreach (var field in identity.EnumerateObject())
            {
                var expires = field.Name == "expires_us" && field.Value.ValueKind == JsonValueKind.Number;
                properties.Add(new("Server Identity", expires ? "Certificate Expires" : Insights.Label(field.Name),
                    expires && field.Value.TryGetInt64(out var time) ? CertificateInventory.At(time) :
                        field.Value.ToString(),
                    "Previous presentation by service name or address, transport and port in retained capture history."));
            }

        // Display both initial SSH preference lists and directional selections with their role evidence.
        if (crypto.TryGetProperty("ssh_peers", out var peers) && peers.ValueKind == JsonValueKind.Array)
        {
            var rolesKnown = Value(crypto, "ssh_roles_known") == "True";
            var index = 0;
            foreach (var peer in peers.EnumerateArray())
            {
                var category = rolesKnown ? index == 0 ? "SSH Client Offers" : "SSH Server Offers" :
                    index == 0 ? "SSH Source Offers" : "SSH Destination Offers";
                AddObject(category, peer,
                    "Observed initial SSH messages. Roles require captured TCP connection setup.");
                index++;
            }
            if (crypto.TryGetProperty("ssh_selection", out var selection))
                foreach (var field in selection.EnumerateObject())
                    properties.Add(new("SSH Negotiation", Insights.Label(field.Name),
                        EvidenceLabels.Format(field.Value.ToString()),
                        Value(crypto, "ssh_selection_evidence")));
            foreach (var field in new[] { "ssh_host_key_type", "ssh_host_key_sha256", "ssh_host_key_bits",
                "ssh_exchange_signature", "ssh_host_key_trust" })
                if (Value(crypto, field) is { Length: > 0 } value)
                    properties.Add(new("SSH Host Key", Insights.Label(field), value,
                        "Observed public key metadata; SHA-256 is hexadecimal. " +
                        "Signature validity and host trust are unverified."));
            if (crypto.TryGetProperty("ssh_host_certificate", out var certificate) &&
                certificate.ValueKind == JsonValueKind.Object)
                foreach (var field in certificate.EnumerateObject())
                {
                    var value = field.Value.ToString();
                    if (field.Value.ValueKind == JsonValueKind.Array)
                        value = field.Value.GetArrayLength() == 0 ?
                            field.Name == "principals" ? "Any Principal" : EvidenceLabels.NotPresent :
                            string.Join(", ", field.Value.EnumerateArray().Select(item => item.ToString()));
                    if (field.Name is "valid_after" or "valid_before" &&
                        field.Value.ValueKind == JsonValueKind.Number &&
                        field.Value.TryGetUInt64(out var seconds))
                        value = seconds == ulong.MaxValue ? "No Expiry" :
                            seconds <= DatabaseSource.MaximumTimeSeconds ?
                            DateTimeOffset.FromUnixTimeSeconds((long)seconds).ToString("yyyy-MM-dd HH:mm:ss 'UTC'") :
                            $"{seconds} seconds since Unix epoch";
                    properties.Add(new("SSH Host Certificate", Insights.Label(field.Name), value,
                        "Public certificate metadata. CA signature validity, certificate validity, " +
                        "and host trust are unverified."));
                }
        }

        // Protocol fields retain their packet provenance without implying authenticated tunnel completion.
        if (values.GetValueOrDefault("Protocol") is "WireGuard" or "IKEv1" or "IKEv2" or "OpenVPN")
            foreach (var field in crypto.EnumerateObject())
            {
                if (field.Name.StartsWith("wireguard_", StringComparison.Ordinal) ||
                    field.Name.StartsWith("ike_", StringComparison.Ordinal) ||
                    field.Name.StartsWith("ikev1_", StringComparison.Ordinal) ||
                    field.Name.StartsWith("openvpn_", StringComparison.Ordinal) ||
                    field.Name.StartsWith("vpn_", StringComparison.Ordinal))
                {
                    if (field.Name == "openvpn_tls" && field.Value.ValueKind == JsonValueKind.Object)
                        AddObject("OpenVPN Control TLS", field.Value,
                            "Visible control-channel TLS; data-channel cipher is unverified.");
                    else
                        properties.Add(new("VPN Evidence", Insights.Label(field.Name),
                            field.Value.ToString(), "Observed public protocol fields; authentication is unverified."));
                }
            }

        foreach (var field in crypto.EnumerateObject())
        {
            var category = field.Name == "smb_named_pipe_rpc_observed" ? "DCE/RPC Bind" :
                field.Name.StartsWith("smb_quic_", StringComparison.Ordinal) ? "SMB over QUIC" :
                field.Name.StartsWith("ssh1_", StringComparison.Ordinal) ? "SSH 1.x Negotiation" :
                field.Name.StartsWith("gquic_", StringComparison.Ordinal) ? "Google QUIC Client Hello" :
                field.Name.StartsWith("sctp_", StringComparison.Ordinal) ? "SCTP Association" :
                field.Name.StartsWith("rdp_udp_", StringComparison.Ordinal) ? "RDP-UDP Negotiation" :
                field.Name.StartsWith("pptp_", StringComparison.Ordinal) ? "PPTP Tunnel" :
                field.Name.StartsWith("l2tp_", StringComparison.Ordinal) ? "L2TP Tunnel" :
                field.Name.StartsWith("ppp_", StringComparison.Ordinal) ? "PPP Negotiation" :
                field.Name.StartsWith("macsec_", StringComparison.Ordinal) ? "MACsec Security Tag" :
                field.Name.StartsWith("smb_", StringComparison.Ordinal) ? "SMB Negotiation" :
                field.Name.StartsWith("roce_", StringComparison.Ordinal) ? "RoCE Transport" :
                field.Name.StartsWith("rdp_", StringComparison.Ordinal) ? "RDP Negotiation" :
                field.Name.StartsWith("tds_", StringComparison.Ordinal) ?
                field.Name == "tds_packet_framing_observed" ? "TDS Framing" :
                field.Name.StartsWith("tds_sspi_", StringComparison.Ordinal) ||
                    field.Name.StartsWith("tds_login_", StringComparison.Ordinal) ||
                    field.Name == "tds_unencrypted_login_observed" ? "TDS Authentication" : "TDS Negotiation" :
                field.Name.StartsWith("krb_", StringComparison.Ordinal) ? "Kerberos Exchange" :
                field.Name.StartsWith("ntlm_", StringComparison.Ordinal) ? "NTLM Authentication" :
                field.Name.StartsWith("spnego_", StringComparison.Ordinal) ? "SPNEGO Negotiation" :
                field.Name.StartsWith("ldap_", StringComparison.Ordinal) ? "LDAP Authentication" :
                field.Name.StartsWith("winrm_", StringComparison.Ordinal) ? "WinRM" :
                field.Name.StartsWith("http_", StringComparison.Ordinal) ?
                field.Name.Contains("_auth_", StringComparison.Ordinal) ||
                    field.Name.Contains("_challenge_", StringComparison.Ordinal) ? "HTTP Authentication" : "HTTP" :
                field.Name.StartsWith("rpc_", StringComparison.Ordinal) ? "DCE/RPC Bind" :
                field.Name.StartsWith("starttls_", StringComparison.Ordinal) ? "TLS Upgrade" :
                field.Name.StartsWith("smtp_", StringComparison.Ordinal) ? "SMTP Login" :
                field.Name.StartsWith("imap_", StringComparison.Ordinal) ? "IMAP Login" :
                field.Name.StartsWith("pop3_", StringComparison.Ordinal) ? "POP3 Login" :
                field.Name.StartsWith("ftp_", StringComparison.Ordinal) ? "FTP Login" :
                field.Name.StartsWith("postgresql_", StringComparison.Ordinal) ? "PostgreSQL Negotiation" :
                field.Name.StartsWith("mysql_", StringComparison.Ordinal) ? "MySQL Negotiation" :
                field.Name.StartsWith("redis_", StringComparison.Ordinal) ? "Redis Startup" :
                field.Name.StartsWith("mongodb_", StringComparison.Ordinal) ? "MongoDB Startup" :
                field.Name.StartsWith("mqtt_", StringComparison.Ordinal) ? "MQTT Startup" :
                field.Name.StartsWith("kafka_", StringComparison.Ordinal) ? "Kafka Startup" :
                field.Name.StartsWith("amqp_", StringComparison.Ordinal) ? "AMQP Startup" :
                field.Name.StartsWith("dns_", StringComparison.Ordinal) ? "DNS Transport" :
                field.Name.StartsWith("stun_", StringComparison.Ordinal) ? "STUN" :
                field.Name.StartsWith("turn_", StringComparison.Ordinal) ? "TURN" :
                field.Name.StartsWith("snmp_", StringComparison.Ordinal) ? "SNMP" :
                field.Name.StartsWith("eapol_", StringComparison.Ordinal) ? "802.1X" :
                field.Name.StartsWith("radius_", StringComparison.Ordinal) ? "RADIUS" :
                field.Name.StartsWith("eap_", StringComparison.Ordinal) ? "EAP Authentication" :
                field.Name.StartsWith("ipsec_", StringComparison.Ordinal) ? "IPsec Association" :
                field.Name.StartsWith("ssl2_", StringComparison.Ordinal) ? "SSL 2.0 Handshake" : "";
            if (category.Length == 0 || field.Name == "http_host")
                continue;

            if (field.Name == "rpc_binds" && field.Value.ValueKind == JsonValueKind.Array)
            {
                var index = 0;
                foreach (var bind in field.Value.EnumerateArray())
                {
                    if (bind.ValueKind == JsonValueKind.Object)
                        AddObject($"DCE/RPC Bind {++index:00}", bind,
                            "Requested bind authentication; an accepted bind or protected traffic is unverified.");
                }
                continue;
            }

            // Keep RDMA payload protection separate from SMB message protection in the inspector.
            if (field.Name is "smb_rdma_read_transform" or "smb_rdma_write_transform" &&
                field.Value.ValueKind == JsonValueKind.Object)
            {
                var operation = field.Name == "smb_rdma_read_transform" ? "Read" : "Write";
                AddObject($"SMB RDMA {operation}", field.Value,
                    "Observed RDMA payload protection metadata. Signatures are not verified; payload protection " +
                    "and SMB message protection are separate evidence.");
                continue;
            }
            if (field.Name is "smb_direct_client_negotiation" or "smb_direct_server_negotiation" &&
                field.Value.ValueKind == JsonValueKind.Object)
            {
                var side = field.Name.Contains("_client_", StringComparison.Ordinal) ? "Client" : "Server";
                AddObject($"SMB Direct {side}", field.Value,
                    "Observed RDMA transport negotiation. Transport limits and versions do not establish " +
                    "SMB signing, encryption, authentication, or connection completion.");
                continue;
            }
            if (field.Name.StartsWith("tds_", StringComparison.Ordinal) &&
                field.Value.ValueKind == JsonValueKind.Object)
            {
                var side = field.Name.EndsWith("_prelogin", StringComparison.Ordinal) ?
                    Insights.Label(field.Name[4..^9]) : "Peer";
                foreach (var option in field.Value.EnumerateObject())
                {
                    var optionValue = option.Value.ToString();
                    if (option.Name == "encryption" && option.Value.ValueKind == JsonValueKind.Number &&
                        option.Value.TryGetByte(out var encryption))
                        optionValue = (encryption & TdsEncryptionMask) switch
                        {
                            0 => "Available, Off",
                            1 => "Available, On",
                            2 => "Not Supported",
                            3 => "Required",
                            _ => $"Unknown (0x{encryption:X2})"
                        };
                    properties.Add(new($"TDS {side} PRELOGIN", Insights.Label(option.Name), optionValue,
                        "Public PRELOGIN negotiation. Encryption settings do not establish TLS completion " +
                        "or SQL authentication."));
                }
                continue;
            }

            // Expand Kerberos, NTLM, and bind evidence into one row per component; nothing here verifies
            // authentication.
            if (field.Name.StartsWith("krb_", StringComparison.Ordinal) ||
                field.Name.StartsWith("ntlm_", StringComparison.Ordinal) || field.Name == "smb_legacy_session_setup" ||
                field.Name is "ldap_bind_request" or "ldap_bind_response")
            {
                var message = Insights.Label(field.Name);
                if (field.Value.ValueKind == JsonValueKind.Object)
                    foreach (var component in field.Value.EnumerateObject())
                        properties.Add(new(category, $"{message}: {Insights.Label(component.Name)}",
                            component.Value.ValueKind == JsonValueKind.Array ?
                                string.Join(", ", component.Value.EnumerateArray().Select(item => item.ToString())) :
                                component.Value.ToString(),
                            "Observed cleartext protocol fields. Encryption types, flags, and attributes do not " +
                            "establish successful authentication; names, challenges, and responses are not retained."));
                else
                    properties.Add(new(category, message, field.Value.ToString()));
                continue;
            }
            var value = category == "HTTP" && field.Value.ValueKind == JsonValueKind.Array ?
                Value(crypto, field.Name) : field.Value.ToString();
            if (field.Name is "smb_selected_cipher" or "smb_offered_ciphers" or "smb_selected_signing_algorithm" or
                "smb_offered_signing_algorithms" or "smb_selected_dialect" or "smb_offered_dialects")
                value = field.Value.ValueKind == JsonValueKind.Array ?
                    string.Join(", ", field.Value.EnumerateArray()
                        .Select(item => AlgorithmCatalog.DescribeField(field.Name, item.ToString()))) :
                    AlgorithmCatalog.DescribeField(field.Name, value);
            string RdpSecurity(uint selected) => selected switch
            {
                0 => "Standard RDP Security",
                RdpProtocolTls => "TLS",
                RdpProtocolHybrid => "CredSSP (HYBRID)",
                RdpProtocolRdsTls => "RDSTLS",
                RdpProtocolHybridEx => "CredSSP with Early Authorization (HYBRID_EX)",
                RdpProtocolRdsAad => "RDS AAD Authentication",
                _ => $"Unknown (0x{selected:X8})"
            };
            if (field.Name is "rdp_selected_protocol" or "rdp_requested_protocols" &&
                field.Value.ValueKind == JsonValueKind.Number && field.Value.TryGetUInt32(out var selected))
                value = field.Name == "rdp_selected_protocol" || selected == 0 ? RdpSecurity(selected) :
                    string.Join(", ", RdpProtocolFlags.Where(flag => (selected & flag) != 0)
                        .Select(RdpSecurity).Concat((selected & ~RdpKnownProtocolMask) != 0 ?
                            [RdpSecurity(selected & ~RdpKnownProtocolMask)] : []));
            else if (field.Name == "rdp_failure_code" && field.Value.ValueKind == JsonValueKind.Number &&
                field.Value.TryGetUInt32(out var failure))
                value = failure switch
                {
                    1 => "TLS Required by Server",
                    2 => "TLS Disallowed by Server",
                    3 => "Server Certificate Unavailable",
                    4 => "Inconsistent Security Protocols",
                    5 => "CredSSP Required by Server",
                    6 => "TLS with Client Certificate Required",
                    7 => "Entra Authentication Required by Server",
                    _ => $"Unknown (0x{failure:X8})"
                };

            // Resolved outcomes state how they were derived instead of sharing the description of fields as sent.
            properties.Add(new(category, Insights.Label(field.Name), value, field.Name switch
            {
                "smb_quic_selected_alpn" =>
                    "A matched endpoint reported a successful QUIC handshake with SMB selected.",
                "smb_quic_evidence" =>
                    "The client included smb in its ALPN list. Only an endpoint can confirm selection.",
                _ when category == "MACsec Security Tag" =>
                    "Visible Ethernet security tag fields. The integrity check value is unverified.",
                _ when category is "PPP Negotiation" or "PPTP Tunnel" or "L2TP Tunnel" =>
                    "Clear tunnel and PPP fields. Acknowledging an option does not establish authentication.",
                _ when category is "SCTP Association" or "RDP-UDP Negotiation" =>
                    "Visible transport and hello fields. A server selection does not establish session completion.",
                _ when category is "Google QUIC Client Hello" or "SSH 1.x Negotiation" =>
                    "Initial handshake fields. Server identity and session completion are unverified.",
                _ when field.Name.StartsWith("http_", StringComparison.Ordinal) && category == "HTTP" =>
                    "Public metadata from cleartext HTTP. Distinct values " +
                    "are limited to 16 per field; request targets, cookies, bodies, and credentials are not stored. " +
                    "Supported upgrades continue as HTTP/2 or TLS; other upgrades end HTTP inspection.",
                "tds_negotiated_encryption" =>
                    "Resolved from both PRELOGIN encryption settings. Login only leaves traffic after the login " +
                    "unencrypted, and None leaves the login unencrypted as well. A negotiated outcome does not " +
                    "establish TLS completion or SQL authentication.",
                "tds_unencrypted_login_observed" =>
                    "A LOGIN7 packet was sent outside TLS. Its SSPI exchange is inspected for authentication " +
                    "metadata; credential bytes are not retained.",
                "postgresql_cleartext_password_observed" or "mysql_cleartext_password_observed" =>
                    "A password was sent outside encryption. Credential bytes and application data are not retained.",
                "postgresql_server_authentication_result" or "mysql_server_authentication_result" =>
                    "The server's authentication reply was observed in cleartext; peer authenticity is unverified.",
                _ when field.Name.StartsWith("ipsec_", StringComparison.Ordinal) =>
                    "ESP/AH headers identify an association without proving authenticity or algorithms. " +
                    "Windows algorithm metadata, when present, is matched by addresses, encapsulation, protocol, " +
                    "and SPI in the timestamped Windows association snapshot.",
                "tds_sspi_response_observed" or "tds_sspi_continuation_observed" =>
                    "An SSPI token was observed in an unencrypted TDS login exchange. Its authentication metadata " +
                    "does not establish that login succeeded.",
                "rdp_client_security_exchange_observed" or "rdp_encrypted_client_random_bytes" or
                    "rdp_key_exchange" =>
                    "The client sent an RSA-encrypted random in the Standard RDP Security exchange. The random " +
                    "and session keys are not retained or verified.",
                "smb_legacy_selected_dialect" =>
                    "The client's offered dialect at the index the server selected. SMB1 selections do not " +
                    "establish authentication, signing, or encryption.",
                "smb_named_pipe_rpc_observed" =>
                    "A DCE/RPC bind was observed through an SMB pipe. Its requested authentication and protection " +
                    "level do not establish that the bind was accepted.",
                "smb_legacy_nt_response" or "smb_legacy_lm_response" or "smb_legacy_plaintext_password" or
                    "smb_legacy_anonymous_session" =>
                    "Resolved from the form of the SMB1 session setup's password fields and the password mode " +
                    "the server negotiated. Passwords, responses, and account names are not retained, and the " +
                    "form does not establish that authentication succeeded.",
                "ldap_plaintext_password" =>
                    "A simple bind or the PLAIN mechanism sent a password outside TLS. The password and the " +
                    "bind name are not retained.",
                "ldap_messages_after_bind" or "ldap_session_protection" =>
                    "Resolved from how the first message after an accepted bind was framed. Only a SASL " +
                    "security layer signs or seals an LDAP session outside TLS; None means later requests and " +
                    "results cross the network unprotected.",
                "ssl2_server_ciphers" =>
                    "Cipher kinds the server listed in its SSL 2.0 hello. The client chooses among them in its " +
                    "next message, so the list is not a selection.",
                _ => "Observed protocol fields. Capabilities and selections do not establish successful " +
                    "authentication; an SMB encrypted transform is separate evidence of encrypted framing, " +
                    "not peer trust."
            }));
        }

        // Visible connection IDs link paths without proving encrypted path validation.
        if (crypto.TryGetProperty("quic_paths", out var paths) && paths.ValueKind == JsonValueKind.Array)
        {
            var index = 0;
            foreach (var path in paths.EnumerateArray())
            {
                var category = $"QUIC Path {++index:00}";
                properties.Add(new(category, "Client", Value(path, "source_address") + ":" +
                    Value(path, "source_port")));
                properties.Add(new(category, "Server", Value(path, "destination_address") + ":" +
                    Value(path, "destination_port")));
                properties.Add(new(category, "First Observed", At(Value(path, "first_us"))));
                properties.Add(new(category, "Last Observed", At(Value(path, "last_us"))));
                properties.Add(new(category, "Packets", Value(path, "packets"),
                    "Visible connection ID association; encrypted path validation is unverified."));
            }
        }

        // Keep every retained hello's wire-order offers separate from the final selection.
        if (stages.ValueKind == JsonValueKind.Array)
        {
            string Id(JsonElement element, string name) => element.TryGetProperty(name, out var value) &&
                value.ValueKind == JsonValueKind.Number && value.TryGetUInt16(out var number) ?
                    AlgorithmCatalog.DescribeField(name, $"0x{number:X4}") : "";
            string Ids(JsonElement element, string name)
            {
                if (!element.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Array)
                    return "";
                if (value.GetArrayLength() == 0)
                    return EvidenceLabels.NotPresent;
                return string.Join(", ", value.EnumerateArray().Select(item =>
                {
                    var id = item.GetUInt32();
                    return AlgorithmCatalog.DescribeField(name, id > 0xffff ? $"0x{id:X6}" : $"0x{id:X4}");
                }));
            }
            foreach (var stage in stages.EnumerateArray())
            {
                var type = Value(stage, "type");
                var ordinal = Value(stage, "ordinal").PadLeft(2, '0');
                var category = $"Negotiation {ordinal} · {type}";
                void Add(string name, string value, string evidence = "") => properties.Add(new(category, name,
                    EvidenceLabels.Format(value), evidence));
                Add("Observed", At(Value(stage, "timestamp_us")), "Time the complete handshake message was observed.");
                Add("Handshake Bytes", Value(stage, "handshake_bytes"),
                    values.GetValueOrDefault("Protocol") == "DTLS" ?
                        "Includes the twelve-byte DTLS handshake header; excludes record headers." :
                        "Includes the four-byte handshake header; excludes TLS record headers.");
                Add("Legacy Version", Id(stage, "legacy_version"));
                Add("Extension IDs", Ids(stage, "extension_ids"), "Extension identifiers in wire order.");
                if (type == "ClientHello")
                {
                    Add("SNI", Value(stage, "sni"));
                    Add("ECH Indication", Value(stage, "ech_offered") is "True" or "1" ?
                        "Outer Hello; ECH Offered / Possibly GREASE" : EvidenceLabels.NotObserved);
                    Add("ALPN Offers", stage.TryGetProperty("alpn", out var alpn) &&
                        alpn.ValueKind == JsonValueKind.Array && alpn.GetArrayLength() == 0 ?
                        EvidenceLabels.NotPresent : Value(stage, "alpn"));
                    Add("Supported Version IDs", Ids(stage, "offered_version_ids"));
                    Add("Cipher Suite IDs", Ids(stage, "cipher_ids"));
                    Add("Supported Group IDs", Ids(stage, "group_ids"));
                    Add("Signature Algorithm IDs", Ids(stage, "signature_ids"));
                    Add("Certificate Signature IDs", Ids(stage, "certificate_signature_ids"));
                }
                else
                {
                    Add("Selected Version", Id(stage, "selected_version"));
                    Add("Selected Cipher ID", Id(stage, "cipher_id"));
                    Add(type == "HelloRetryRequest" ? "Requested Group ID" : "Selected Group ID",
                        Id(stage, "selected_group_id"));
                }
                if (stage.TryGetProperty("key_shares", out var shares) && shares.ValueKind == JsonValueKind.Array)
                    Add("Key Shares", shares.GetArrayLength() == 0 ? EvidenceLabels.NotPresent :
                        string.Join(", ", shares.EnumerateArray().Select(share =>
                        $"{Id(share, "group_id")} ({Value(share, "bytes")} Bytes)")),
                        "Group IDs and encoded key-exchange lengths in wire order; key material is not retained.");
            }
        }

        // Keep endpoint authentication results and their provenance separate from visible packet selections.
        for (var index = 0; index < endpointEvidence.Length; index++)
        {
            var evidence = endpointEvidence[index];
            var category = $"Endpoint Evidence {index + 1}";
            if (Value(evidence, "protocol") == "Raw")
            {
                foreach (var field in new[] { "provider", "success", "match", "pid", "process_started_us",
                    "timestamp_us", "algorithm", "mode", "key_bits" })
                    properties.Add(new(category, Insights.Label(field), field.EndsWith("_us") ?
                        At(Value(evidence, field)) : Value(evidence, field),
                        "Public encryption metadata reported by the matched process. " +
                        "The algorithm is not inferred from ciphertext."));
                continue;
            }
            foreach (var (name, field) in new[]
            {
                ("Provider", "provider"), ("Observation", "observation"),
                ("Reported Success", "success"), ("Match", "match"),
                ("Process ID", "pid"), ("Process Started", "process_started_us"), ("Local Role", "local_role"),
                ("Event ID", "event_id"), ("Reported At", "timestamp_us"),
                ("Peer Handshake Signature", "handshake_signature"),
                ("Peer Signature Scheme ID", "handshake_signature_id"),
                ("Local Handshake Signature", "local_handshake_signature"),
                ("Local Signature Scheme ID", "local_handshake_signature_id"),
                ("Local Authentication Classification", "local_authentication_class"),
                ("Authentication Classification", "authentication_class"), ("Selected ALPN", "selected_alpn")
            })
                properties.Add(new(category, name, field.EndsWith("_us") ? At(Value(evidence, field)) :
                    AlgorithmCatalog.DescribeField(field, Value(evidence, field)),
                    "Public result reported by the endpoint adapter; see Match for packet association."));
            properties.Add(new(category, "Peer Verification", Value(evidence, "peer_verified") switch
            {
                "1" => "Endpoint Reported Verified",
                "0" => "Endpoint Reported Unverified",
                _ => EvidenceLabels.NotObserved
            }, "Collector does not independently validate the endpoint's trust policy."));
        }
        return properties;
    }

    private static void AuthenticationValues(JsonElement crypto, FieldIndex fields, string encoded,
        Dictionary<string, string> values)
    {
        string Json(string name) => fields.Text(name);

        // Findings for other protocols assess what was selected or used; offered algorithms are not included.
        string Component(string name, string component) => fields[name] is { ValueKind: JsonValueKind.Object } parent ?
            Value(parent, component) : "";

        // Reading a property name allocates it, so rows without Kerberos evidence skip the enumeration.
        values["KerberosEncryption"] = !encoded.Contains("\"krb_", StringComparison.Ordinal) ? "" :
            string.Join(", ", crypto.EnumerateObject()
                .Where(field => field.Name.StartsWith("krb_", StringComparison.Ordinal) &&
                    field.Value.ValueKind == JsonValueKind.Object)
                .SelectMany(field => field.Value.EnumerateObject())
                .Where(component => component.Name == "encryption" ||
                    component.Name.EndsWith("_encryption", StringComparison.Ordinal))
                .Select(component => component.Value.ToString()).Distinct());
        values["NtlmResponse"] = Component("ntlm_authenticate", "nt_response") is { Length: > 0 } nt ? nt :
            Json("smb_legacy_nt_response");
        values["LmResponse"] = Component("ntlm_authenticate", "lm_response") is { Length: > 0 } lm ? lm :
            Json("smb_legacy_lm_response");
        values["SmbPassword"] = Json("smb_legacy_plaintext_password") == "True" ? "Plaintext" : "";
        values["LdapPassword"] = Json("ldap_plaintext_password") == "True" ? "Plaintext" : "";
        values["LdapProtection"] = Json("ldap_session_protection");
        values["SmbLegacyFormat"] = Json("smb_legacy_response_format");
        values["RdpSecurity"] = Json("rdp_selected_protocol") == "0" ||
            Json("rdp_server_encryption_method") is not ("" or "None") ? "Standard" : "";
        values["UpgradeResult"] = Json("starttls_result");
        values["TdsEncryption"] = Json("tds_negotiated_encryption");
        values["TdsLogin"] = Json("tds_unencrypted_login_observed") == "True" ? "Unencrypted" : "";
        foreach (var auth in CleartextAuth)
            values[auth.Column] = Json(auth.Field) == "True" ? "Observed" : "";
        values["SmtpLogin"] = Json("smtp_auth_plain_observed") == "True" ||
            Json("smtp_auth_login_observed") == "True" ? "Observed" : "";
        values["ImapLogin"] = Json("imap_plaintext_login_observed") == "True" ||
            Json("imap_auth_plain_observed") == "True" ? "Observed" : "";
        values["Pop3Login"] = Json("pop3_plaintext_password_observed") == "True" ||
            Json("pop3_auth_plain_observed") == "True" ? "Observed" : "";
        values["FtpLogin"] = Json("ftp_plaintext_password_observed") == "True" ? "Observed" : "";
    }

    // Scope each requirement to its own exchange, even when a later TLS handshake supplies the row label.
    internal static void AssessApplication(FlowEvidence flow, JsonElement crypto, string encoded)
    {
        if (flow.Protocol is "TLS" or "DTLS" &&
            !encoded.Contains("_observed", StringComparison.Ordinal) &&
            !encoded.Contains("tds_", StringComparison.Ordinal) && !encoded.Contains("rdp_", StringComparison.Ordinal) &&
            !encoded.Contains("ntlm_", StringComparison.Ordinal) && !encoded.Contains("krb_", StringComparison.Ordinal) &&
            !encoded.Contains("ldap_", StringComparison.Ordinal) &&
            !encoded.Contains("smb_legacy_", StringComparison.Ordinal))
            return;
        var fields = new FieldIndex();
        fields.Read(crypto);
        var values = new Dictionary<string, string>();
        AuthenticationValues(crypto, fields, encoded, values);
        void Issue(ApplicationEvidence kind, string message, bool unknown = false)
        {
            flow.Application |= kind;
            flow.ApplicationIssues.Add((kind, new(unknown ? PolicyResult.Insufficient : PolicyResult.Violation, message)));
        }

        if (flow.Protocol == "TDS" || fields["tds_packet_framing_observed"].ValueKind == JsonValueKind.True ||
            values["TdsEncryption"].Length > 0 || values["TdsLogin"].Length > 0)
        {
            flow.Application |= ApplicationEvidence.Tds;
            if (values["TdsLogin"].Length > 0)
                Issue(ApplicationEvidence.Tds, "Unencrypted TDS login observed");
            else if (values["TdsEncryption"] is "None" or "Login only")
                Issue(ApplicationEvidence.Tds, "TDS encryption does not cover the entire session");
            else if (values["TdsEncryption"] != "Entire session")
                Issue(ApplicationEvidence.Tds, "Full TDS encryption selection unavailable", true);
        }
        if (flow.Protocol == "RDP" || fields["rdp_requested_protocols"].ValueKind == JsonValueKind.Number ||
            fields["rdp_selected_protocol"].ValueKind == JsonValueKind.Number)
        {
            flow.Application |= ApplicationEvidence.Rdp;
            if (values["RdpSecurity"] == "Standard")
                Issue(ApplicationEvidence.Rdp, "Standard RDP Security selected");
            else if (fields.Text("rdp_selected_protocol") is not ("1" or "2" or "4" or "8" or "16"))
                Issue(ApplicationEvidence.Rdp, "RDP security selection unavailable", true);
        }
        if (values["NtlmResponse"].Length > 0 || values["LmResponse"].Length > 0)
        {
            flow.Application |= ApplicationEvidence.Ntlm;
            if (values["NtlmResponse"].StartsWith("NTLMv1", StringComparison.Ordinal) || values["LmResponse"] == "LM")
                Issue(ApplicationEvidence.Ntlm, "NTLMv1 or LM response observed");
            else if (!values["NtlmResponse"].StartsWith("NTLMv2", StringComparison.Ordinal))
                Issue(ApplicationEvidence.Ntlm, "NTLM response form unavailable", true);
        }
        if (values["KerberosEncryption"].Length > 0)
        {
            flow.Application |= ApplicationEvidence.Kerberos;
            if (LegacyKerberos(values["KerberosEncryption"]))
                Issue(ApplicationEvidence.Kerberos, "Legacy Kerberos encryption observed");
        }
        if (values["TdsLogin"].Length > 0 || values["SmbPassword"] == "Plaintext" ||
            values["LdapPassword"] == "Plaintext" || values["HttpBasic"] == "Observed" ||
            values["RedisLogin"] == "Observed" || values["MqttLogin"] == "Observed" ||
            values["PostgresqlPassword"] == "Observed" || values["MysqlPassword"] == "Observed" ||
            CleartextLogins.Any(login => values[login.Column] == "Observed"))
            Issue(ApplicationEvidence.Cleartext, "Cleartext login observed");
    }

    private static bool LegacyKerberos(string kerberos) => kerberos.Split(", ").Any(type =>
        type.StartsWith("rc4", StringComparison.Ordinal) || type.StartsWith("des", StringComparison.Ordinal));

    // Evaluate the selected algorithms with the same thresholds as the connection inspector. An alert
    // describes the outcome of an exchange and by itself says nothing about cryptographic strength.
    internal static string? StrengthFinding(FindingPolicy policy, int tls, string encryption, string exchange,
        string authentication, JsonElement crypto = default, string encoded = "")
    {
        if (encryption == "Unencrypted")
            return "Unencrypted traffic observed";
        var values = new Dictionary<string, string>
        {
            ["TlsNumber"] = tls.ToString(CultureInfo.InvariantCulture),
            ["Encryption"] = encryption,
            ["KeyExchange"] = exchange,
            ["Authentication"] = authentication
        };
        if (crypto.ValueKind == JsonValueKind.Object)
        {
            var fields = new FieldIndex();
            fields.Read(crypto);
            values["Protocol"] = fields.Text("protocol");
            values["DhBits"] = fields.Text("dh_parameter_bits");
            values["Ems"] = Flag(fields.Text("ems_selected"));
            var compression = fields.Text("compression_method");
            values["Compression"] = compression == "0" ? "None" : compression;
            AuthenticationValues(crypto, fields, encoded, values);
        }
        return Findings(values, policy).FirstOrDefault();
    }

    public static IEnumerable<string> Findings(IReadOnlyDictionary<string, string> values, FindingPolicy policy)
    {
        var tls = int.TryParse(values.GetValueOrDefault("TlsNumber"), out var number) ? number : 0;
        if (tls != 0 && tls < policy.MinimumTls)
            yield return "Protocol below configured minimum";
        var encryption = values.GetValueOrDefault("Encryption", "");
        if (encryption is "NULL" or "RC4_128" or "RC4_40" or "RC2_CBC_128" or "RC2_CBC_40" or "IDEA_CBC" or
            "3DES_EDE" or "DES40" or "DES_CBC")
            yield return "Legacy or null encryption selected";
        if (values.GetValueOrDefault("KeyExchange") == "RSA")
            yield return "Static RSA key exchange selected";
        if (values.GetValueOrDefault("Authentication") == "Anonymous")
            yield return "Anonymous authentication selected";
        if (int.TryParse(values.GetValueOrDefault("DhBits"), out var bits) && bits < policy.MinimumDhBits)
            yield return "DH parameter size below configured minimum";
        if (tls == CryptoPolicy.Tls12Version && policy.WarnMissingEms &&
            values.GetValueOrDefault("Ems") == EvidenceLabels.NotPresent)
            yield return "Extended master secret not selected";
        if (values.GetValueOrDefault("Compression") is { Length: > 0 } compression && compression != "None")
            yield return "TLS compression selected";
        if (values.GetValueOrDefault("Protocol") == "SSH")
        {
            if (values.GetValueOrDefault("KeyExchange") == "diffie-hellman-group1-sha1")
                yield return "Legacy SSH key exchange selected";
            if (values.GetValueOrDefault("Authentication") is "ssh-rsa" or "ssh-dss")
                yield return "Legacy SSH host-key signature selected";
        }
        if (values.GetValueOrDefault("AlertLevel") == "Fatal")
            yield return "Plaintext fatal alert observed";

        // These conditions are fixed: each reflects a deprecated mechanism or the absence of encryption.
        if (values.GetValueOrDefault("KerberosEncryption") is { Length: > 0 } kerberos &&
            LegacyKerberos(kerberos))
            yield return "Legacy Kerberos encryption observed";
        if (values.GetValueOrDefault("NtlmResponse", "").StartsWith("NTLMv1", StringComparison.Ordinal))
            yield return "NTLMv1 response observed";
        if (values.GetValueOrDefault("LmResponse") == "LM")
            yield return "LM response observed";
        if (values.GetValueOrDefault("SmbPassword") == "Plaintext")
            yield return "Plaintext SMB password observed";
        if (values.GetValueOrDefault("SmbLegacyFormat") is { Length: > 0 })
            yield return "SMB1 dialect selected";
        if (values.GetValueOrDefault("LdapPassword") == "Plaintext")
            yield return "Plaintext LDAP password observed";
        if (values.GetValueOrDefault("LdapProtection") == "None")
            yield return "Unsigned LDAP session observed";
        if (values.GetValueOrDefault("RdpSecurity") == "Standard")
            yield return "Standard RDP Security selected";
        if (values.GetValueOrDefault("UpgradeResult") is "Skipped" or "Rejected")
            yield return "TLS upgrade " + values["UpgradeResult"].ToLowerInvariant();
        if (values.GetValueOrDefault("TdsLogin") == "Unencrypted")
            yield return "Unencrypted TDS login observed";
        else if (values.GetValueOrDefault("TdsEncryption") == "None")
            yield return "Unencrypted TDS session negotiated";
        else if (values.GetValueOrDefault("TdsEncryption") == "Login only")
            yield return "Login-only TDS encryption negotiated";
        foreach (var auth in CleartextAuth)
            if (values.GetValueOrDefault(auth.Column) == "Observed")
                yield return auth.Finding;
        foreach (var login in CleartextLogins)
            if (values.GetValueOrDefault(login.Column) == "Observed")
                yield return login.Finding;
    }
}

public sealed record ColumnDefinition(string Name, string Caption, string Category, int Width,
    bool Visible = false, string Description = "")
{
    // The inspector omits unrelated properties. A fixed grid column still needs an explicit state.
    internal bool AppliesTo(Dictionary<string, string> values)
    {
        var protocol = values.GetValueOrDefault("Protocol", "TLS");
        if (protocol is not ("TLS" or "DTLS") &&
            (Category is "QUIC" or "PQC Evidence" or "Client Offers" or "Session Behavior" or "Extensions" or
                "Certificates" or "Endpoint Authentication" ||
             Name is "ClientHello" or "ServerHello" or "HelloLatency" or "Retry" or "RetryTime" or "RetryGroup" or
                "Alert" or "AlertLevel" or "AlertSide" or "AlertTime" or "Signature" or "ClientSignature" or
                "ClientAuth" or "Compression" or "Visibility" or "PrfHash" or "HkdfHash" or "Ech" or
                "SelectedAlpn" or "Hash"))
            return false;
        if (protocol == "DTLS" && Name is ("Retry" or "RetryGroup") &&
            values.GetValueOrDefault("DtlsCookie") == "Observed" && values.GetValueOrDefault("Tls") != "DTLS 1.3")
            return false;
        if (protocol == "HTTP" && (Name == "Sni" || Category == "Authentication" ||
            Category == "Server Selection" && Name != "Encryption"))
            return false;
        if (Name is "ClientServiceName" or "ServerServiceName")
        {
            var process = Name == "ClientServiceName" ? "ClientProcess" : "ServerProcess";
            return values.GetValueOrDefault(Name, "").Length > 0 ||
                string.Equals(values.GetValueOrDefault(process), "svchost.exe", StringComparison.OrdinalIgnoreCase);
        }
        return Category switch
        {
            "Raw Classification" or "Raw Endpoint" => protocol == "Unknown",
            "DTLS" => protocol == "DTLS",
            "QUIC" => values.GetValueOrDefault("Transport") == "QUIC",
            "SSH" => protocol == "SSH",
            _ => true
        };
    }

    internal string Display(Dictionary<string, string> values)
    {
        var value = values.GetValueOrDefault(Name, "");
        if (value.Length > 0 && Name is "OfferedCiphers" or "ClientExtensions" or "ServerExtensions")
        {
            // Use the same registry as the corresponding negotiation stage.
            var field = Name == "OfferedCiphers" ? "cipher_ids" : "extension_ids";
            return string.Join(", ", value.Split(',', StringSplitOptions.TrimEntries)
                .Select(id => AlgorithmCatalog.DescribeField(field, id)));
        }
        if (Name == "Findings" && value.Length == 0)
            return EvidenceLabels.NotPresent;
        if (Name == "Process" && value == "Unattributed")
            return EvidenceLabels.NotObserved;
        if (Name == "ServerProcess" && value.Length == 0 && values.GetValueOrDefault("DestinationPid", "").Length > 0)
            return EvidenceLabels.Unknown;
        if (values.GetValueOrDefault("Tls") is "TLS 1.3" or "DTLS 1.3")
        {
            if (Name == "CertificateVisibility" && value is "Encrypted in TLS 1.3" or "Encrypted in DTLS 1.3")
                return EvidenceLabels.Hidden;
            if (value.Length == 0 && Name is "SelectedAlpn" or "Signature" or "ClientSignature" or "Certificate")
                return EvidenceLabels.Hidden;
        }
        return EvidenceLabels.Format(value);
    }
}

public static class ColumnDefinitions
{
    public static readonly ColumnDefinition[] All =
    [
        new("Peer", "Server / Peer", "Connection", 170, true,
            "Observed server name, or destination address when a name is unavailable."),
        new("Transport", "Transport", "Connection", 75),
        new("QuicVersion", "QUIC Version", "QUIC", 100),
        new("QuicOriginalId", "Original Destination ID", "QUIC", 250),
        new("QuicClientId", "Client Source ID", "QUIC", 220),
        new("QuicServerId", "Server Source ID", "QUIC", 220),
        new("QuicRetry", "QUIC Retry", "QUIC", 100),
        new("QuicVisibility", "QUIC Visibility", "QUIC", 350),
        new("QuicPathEvidence", "Path Association Evidence", "QUIC", 350),
        new("QuicPathsDropped", "Unretained Paths", "QUIC", 145),
        new("DtlsCookie", "Cookie Exchange", "DTLS", 150),
        new("DtlsVisibility", "DTLS Visibility", "DTLS", 350),
        new("EndpointProvider", "Endpoint Provider", "Endpoint Authentication", 200),
        new("EndpointSignature", "Peer Endpoint Signature", "Endpoint Authentication", 180),
        new("EndpointLocalSignature", "Local Endpoint Signature", "Endpoint Authentication", 180),
        new("EndpointLocalAuthClass", "Local Endpoint Authentication Class", "Endpoint Authentication", 220),
        new("EndpointAuthClass", "Endpoint Authentication Class", "Endpoint Authentication", 200),
        new("EndpointAlpn", "Endpoint Selected ALPN", "Endpoint Authentication", 160),
        new("EndpointPeerVerification", "Endpoint Peer Verification", "Endpoint Authentication", 220),
        new("Time", "Observed", "Connection", 100, true),
        new("Sni", "SNI", "Connection", 190),
        new("Destination", "Destination", "Connection", 155),
        new("Tls", "Protocol", "Connection", 85, true),
        new("Cipher", "Cipher Suite", "Server Selection", 245),
        new("Group", "Key-Exchange Group", "Server Selection", 145),
        new("GroupClass", "Key Classification", "Server Selection", 130, true,
            "Selected key-exchange group classification; does not assess authentication or handshake success."),
        new("Process", "Local Process", "Processes", 130, true),
        new("ClientServiceName", "Client Service Name", "Processes", 220, Description:
            "Display name of the Windows service hosted by the local client svchost.exe process."),
        new("ServerServiceName", "Server Service Name", "Processes", 220, Description:
            "Display name of the Windows service hosted by the local server svchost.exe process."),
        new("Computer", "Collector Computer", "Connection", 150, Description:
            "Computer running the collector. For imported captures, this is the importing computer."),
        new("ClientOwner", "Client Owner", "Processes", 180, Description:
            "Primary process token user as DOMAIN\\account; applies only to an attributed local process."),
        new("ServerOwner", "Server Owner", "Processes", 180, Description:
            "Primary process token user as DOMAIN\\account; applies only to an attributed local process."),
        new("State", "Observed Messages", "Evidence", 175, Description:
            "Observed protocol messages or a bounded statistical classification; authentication is not implied."),
        new("SshSelectionEvidence", "Selection Evidence", "SSH", 330),
        new("SshVisibility", "SSH Visibility", "SSH", 350),
        new("Classification", "Classification", "Raw Classification", 180),
        new("SampleBytes", "Sample Bytes", "Raw Classification", 120),
        new("SampleEntropy", "Entropy (Bits/Byte)", "Raw Classification", 155),
        new("SampleDirection", "Sample Direction", "Raw Classification", 200),
        new("ClassificationLimit", "Classification Limits", "Raw Classification", 350),
        new("EndpointRawAlgorithm", "Reported Encryption Algorithm", "Raw Endpoint", 230),
        new("EndpointRawMode", "Reported Encryption Mode", "Raw Endpoint", 210),
        new("EndpointRawKeyBits", "Reported Key Bits", "Raw Endpoint", 160),
        new("Findings", "Findings", "Evidence", 160, true,
            "Rules applied to observed parameters; unknown fields are not treated as failures."),
        new("Source", "Source", "Connection", 165),
        new("GroupStatus", "Group Registry Status", "PQC Evidence", 165, Description:
            "Standardization status of the selected group, independent of its cryptographic classification."),
        new("GroupComponents", "Group Components", "PQC Evidence", 230),
        new("GroupReference", "Group Specification", "PQC Evidence", 250),
        new("ClassificationRules", "Classification Rule Version", "PQC Evidence", 195, Description:
            "Collector rules used to classify this observation's selected group."),
        new("NegotiationStages", "Retained Hello Stages", "PQC Evidence", 165),
        new("NegotiationDropped", "Unretained Hello Stages", "PQC Evidence", 180),
        new("NegotiationTruncated", "Stage History Truncated", "PQC Evidence", 175, Description:
            "Whether the collector's bounded history omitted stages; No does not establish complete packet capture."),
        new("KeyExchange", "Key Exchange", "Server Selection", 200, Description:
            "TLS 1.2 cipher-suite family or TLS 1.3 visible key-share/PSK selection; " +
            "resumption can reuse earlier secrets."),
        new("Encryption", "Encryption Algorithm", "Server Selection", 170),
        new("Mode", "Encryption Mode", "Server Selection", 135),
        new("KeyBits", "Symmetric Key Bits", "Server Selection", 140,
            Description: "Algorithm key length, not an overall security-strength estimate."),
        new("Hash", "Cipher Suite Hash", "Server Selection", 145),
        new("RecordMac", "Record Protection", "Server Selection", 145),
        new("PrfHash", "Legacy PRF", "Server Selection", 130),
        new("HkdfHash", "HKDF / Transcript Hash", "Server Selection", 175),
        new("Authentication", "Authentication Selection", "Authentication", 195),
        new("Signature", "Server Handshake Signature", "Authentication", 240),
        new("ClientSignature", "Client Handshake Signature", "Authentication", 240),
        new("ClientAuth", "Client Certificate Authentication", "Authentication", 260),
        new("Certificate", "Server Certificate SHA-256", "Certificates", 280),
        new("CertificateVisibility", "Certificate Visibility", "Certificates", 260),
        new("Psk", "PSK Selection", "Session Behavior", 190),
        new("PskIndex", "Selected PSK Index", "Session Behavior", 150),
        new("PskOffers", "Visible PSK Offers", "Session Behavior", 150),
        new("PskModes", "Offered PSK Modes", "Client Offers", 240),
        new("Resumption", "Resumption Evidence", "Session Behavior", 270),
        new("EarlyData", "Early Data Offered", "Session Behavior", 155),
        new("EarlyAccepted", "Early Data Acceptance", "Session Behavior", 190),
        new("Ems", "Extended Master Secret Selected", "Extensions", 235),
        new("EmsOffered", "Extended Master Secret Offered", "Client Offers", 235),
        new("Renegotiation", "Secure Renegotiation", "Extensions", 190),
        new("Ticket", "Session Ticket Offered", "Client Offers", 170),
        new("Compression", "TLS Compression", "Server Selection", 140),
        new("Downgrade", "Downgrade Sentinel", "Extensions", 220),
        new("OfferedGroups", "Supported Groups", "Client Offers", 320),
        new("OfferedKeyShares", "Key Shares", "Client Offers", 240),
        new("OfferedSignatures", "Signature Algorithms", "Client Offers", 320),
        new("OfferedCertificateSignatures", "Certificate Signature Algorithms", "Client Offers", 320),
        new("OfferedCiphers", "Cipher Suites", "Client Offers", 320),
        new("OfferedVersions", "Protocol Versions", "Client Offers", 180),
        new("OfferedAlpn", "ALPN Offers", "Client Offers", 180),
        new("SelectedAlpn", "Selected ALPN", "Server Selection", 140),
        new("ClientExtensions", "Client Extension IDs", "Extensions", 280),
        new("ServerExtensions", "Server Extension IDs", "Extensions", 240),
        new("Ech", "ECH Indication", "Evidence", 240),
        new("Visibility", "ClientHello Visibility", "Evidence", 270),
        new("Confirmation", "Endpoint Result", "Evidence", 145, true,
            "Endpoint-reported outcomes matched to socket, process lifetime, timing, and selected parameters."),
        new("Evidence", "Evidence Source", "Evidence", 160),
        new("DhBits", "DH Parameter Bits", "Server Selection", 150),
        new("ClientHello", "ClientHello Observed", "Timing", 225),
        new("ServerHello", "ServerHello Observed", "Timing", 225),
        new("HelloLatency", "CH–SH Interval", "Timing", 130, Description:
            "Time between observed complete ClientHello and ServerHello; not full handshake duration."),
        new("Retry", "HelloRetryRequest", "Timing", 160),
        new("RetryTime", "Retry Observed", "Timing", 225),
        new("RetryGroup", "Retry Requested Group", "Timing", 190),
        new("Alert", "Plaintext Alert", "Diagnostics", 210),
        new("AlertLevel", "Alert Level", "Diagnostics", 110),
        new("AlertSide", "Alert Sender", "Diagnostics", 110),
        new("AlertTime", "Alert Observed", "Timing", 225),
        new("Ended", "Last Lifecycle Observation", "Timing", 225),
        new("Termination", "Connection Termination", "Diagnostics", 280),
        new("SourcePid", "Client PID", "Processes", 100),
        new("ProcessPath", "Client Executable", "Processes", 320),
        new("ClientAccount", "Client Account Name", "Processes", 180),
        new("ClientDomain", "Client Account Domain", "Processes", 180),
        new("ClientSid", "Client Account SID", "Processes", 310),
        new("ProcessEvidence", "Client Attribution Evidence", "Processes", 300),
        new("DestinationPid", "Server PID", "Processes", 100),
        new("ServerProcess", "Server Process", "Processes", 160),
        new("ServerPath", "Server Executable", "Processes", 320),
        new("ServerAccount", "Server Account Name", "Processes", 180),
        new("ServerDomain", "Server Account Domain", "Processes", 180),
        new("ServerSid", "Server Account SID", "Processes", 310),
        new("ServerProcessEvidence", "Server Attribution Evidence", "Processes", 300),
        new("Note", "Capture Note", "Diagnostics", 320),
        new("Run", "Capture Session", "Evidence", 260),
        new("Flow", "Flow ID", "Evidence", 100)
    ];

    internal static readonly Dictionary<string, ColumnDefinition> ByName = All.ToDictionary(column => column.Name);
}

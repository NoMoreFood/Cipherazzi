using System.Text.Json;
using System.Xml.Linq;
using Cipherazzi.Data;
using Microsoft.Data.Sqlite;

internal static class ProtocolPolicies
{
    public static void Run(string[] args)
    {
        var output = Path.GetFullPath(args[1]);
        Directory.CreateDirectory(output);
        var path = Path.Combine(output, "protocol-policies.db");
        using var connection = LabDatabase.CopySqlite(args[0], path);
        var fixtures = new[]
        {
            ("SSH 2.0", "SSH", "ssh-good", """
                {"protocol":"SSH","ssh_selection":{"key_exchange":"curve25519-sha256","host_key":"ssh-ed25519",
                "cipher_c2s":"chacha20-poly1305@openssh.com","cipher_s2c":"aes256-gcm@openssh.com"},
                "ssh_host_key_bits":256,
                "ssh_host_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
                """),
            ("SSH 2.0", "SSH", "ssh-weak", """
                {"protocol":"SSH","ssh_selection":{"key_exchange":"diffie-hellman-group1-sha1","host_key":"ssh-rsa",
                "cipher_c2s":"aes128-cbc","cipher_s2c":"aes128-cbc","mac_c2s":"hmac-sha1","mac_s2c":"hmac-sha1"},
                "ssh_host_key_bits":1024,
                "ssh_host_key_sha256":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}
                """),
            ("SSH 2.0", "SSH", "ssh-offers", """{"protocol":"SSH","ssh_peers":[{"kexinit_observed":true}]}"""),
            ("SMB", "SMB", "smb-good", """
                {"protocol":"SMB","smb_selected_dialect":"0x0311","smb_server_signing_required":true,
                "smb_selected_cipher":["0x0002"],"smb_selected_signing_algorithm":["0x0002"],
                "smb_signed_message_observed":true,"smb_encrypted_transform_observed":true}
                """),
            ("SMB", "SMB", "smb-capability", """
                {"protocol":"SMB","smb_selected_dialect":"0x0311","smb_server_signing_required":true,
                "smb_selected_cipher":["0x0002"],"smb_selected_signing_algorithm":["0x0002"],
                "smb_server_capabilities":64}
                """),
            ("SMB", "SMB", "smb-weak", """
                {"protocol":"SMB","smb_selected_dialect":"0x0202","smb_server_signing_required":false,
                "smb_selected_cipher":["0x0001"],"smb_selected_signing_algorithm":["0x0001"]}
                """),
            ("WireGuard", "WireGuard", "wireguard", """
                {"protocol":"WireGuard","encryption":"ChaCha20-Poly1305","key_exchange":"Curve25519",
                "symmetric_key_bits":256,"vpn_authentication":"Unverified"}
                """),
            ("IKEv2", "IKEv2", "ike-good", """
                {"protocol":"IKEv2","encryption":"AES-GCM-16","key_exchange":"Curve25519","symmetric_key_bits":256,
                "vpn_authentication":"Unverified"}
                """),
            ("IKEv2", "IKEv2", "ike-weak", """
                {"protocol":"IKEv2","encryption":"3DES","key_exchange":"MODP 1024","symmetric_key_bits":192,
                "vpn_authentication":"Unverified"}
                """),
            ("IKEv2", "IKEv2", "ike-offers",
                """{"protocol":"IKEv2","ike_offers":[],"vpn_authentication":"Unverified"}"""),
            ("OpenVPN", "OpenVPN", "openvpn-good", """
                {"protocol":"OpenVPN","openvpn_tls_version":"TLS 1.3",
                "openvpn_tls":{"selected_cipher":"TLS_AES_256_GCM_SHA384"},"vpn_authentication":"Unverified"}
                """),
            ("OpenVPN", "OpenVPN", "openvpn-weak", """
                {"protocol":"OpenVPN","openvpn_tls_version":"TLS 1.0",
                "openvpn_tls":{"selected_cipher":"TLS_RSA_WITH_AES_128_CBC_SHA"},"vpn_authentication":"Unverified"}
                """),
            ("OpenVPN", "OpenVPN", "openvpn-offers", """
                {"protocol":"OpenVPN","openvpn_tls_version":"Not selected","vpn_authentication":"Unverified"}
                """),
            ("TLS 1.2", "TLS", "tls", """{"protocol":"TLS","group_class":"Classical"}"""),
            ("PostgreSQL", "PostgreSQL", "postgresql", """
                {"protocol":"PostgreSQL","postgresql_cleartext_password_observed":true}
                """),
            ("MySQL", "MySQL", "mysql", """{"protocol":"MySQL","mysql_cleartext_password_observed":true}"""),
            ("IPsec", "IPsec", "ipsec", """{"protocol":"IPsec","ipsec_protocol":"ESP","ipsec_spi":305419896}""")
        };

        // Retain the collector's schema and process/socket rows while varying realistic protocol outcomes.
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA table_info(connections)";
        var columns = new List<string>();
        using (var reader = command.ExecuteReader())
            while (reader.Read())
                if (reader.GetString(1) != "id")
                    columns.Add(reader.GetString(1));
        command.CommandText = "DELETE FROM connection_certificates; DELETE FROM endpoint_certificates; " +
            "DELETE FROM endpoint_events; DELETE FROM connections WHERE id<>(SELECT min(id) FROM connections)";
        command.ExecuteNonQuery();
        command.CommandText =
            "WITH RECURSIVE copies(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM copies WHERE n<@count) " +
            "INSERT INTO connections(" + string.Join(',', columns) + ") SELECT " +
            string.Join(',', columns.Select(column => column == "flow_id" ? "c.flow_id+n" : "c." + column)) +
            " FROM (SELECT * FROM connections LIMIT 1) c CROSS JOIN copies";
        command.Parameters.AddWithValue("@count", fixtures.Length - 1);
        command.ExecuteNonQuery();
        command.CommandText = "SELECT id FROM connections ORDER BY id";
        var ids = new List<long>();
        using (var reader = command.ExecuteReader())
            while (reader.Read())
                ids.Add(reader.GetInt64(0));
        for (var index = 0; index < fixtures.Length; index++)
        {
            var fixture = fixtures[index];
            command.Parameters.Clear();
            command.CommandText = """
                UPDATE connections SET sni=@name,tls_name=@protocol,tls_version=@version,crypto_json=@json,
                    first_us=@time,last_us=@time+1000,source_process='policy-client',
                    source_path='C:/Lab/policy-client.exe',
                    destination_process='policy-server',destination_path='C:/Lab/policy-server.exe' WHERE id=@id
                """;
            command.Parameters.AddWithValue("@name", fixture.Item3);
            command.Parameters.AddWithValue("@protocol", fixture.Item1);
            command.Parameters.AddWithValue("@version", fixture.Item2 == "TLS" ? 771 : DBNull.Value);
            command.Parameters.AddWithValue("@json", fixture.Item4);
            command.Parameters.AddWithValue("@time", 1000000 + index * 1000000);
            command.Parameters.AddWithValue("@id", ids[index]);
            command.ExecuteNonQuery();
        }
        command.Parameters.Clear();
        command.CommandText = DatabaseSource.RebuildEvidenceColumns;
        command.ExecuteNonQuery();
        var policies = new[]
        {
            new CryptoPolicy { Name = "SSH", Protocol = PolicyProtocol.Ssh,
                AllowedSshKeyExchanges = "curve25519-sha256",
                AllowedSshHostKeys = "ssh-ed25519",
                    AllowedSshCiphers = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                AllowedSshMacs = "implicit-aead", MinimumSshHostKeyBits = 256,
                AllowedSshHostKeyFingerprints = new string('A', 64) },
            new CryptoPolicy { Name = "SMB", Protocol = PolicyProtocol.Smb, MinimumSmbDialect = 0x0311,
                RequireSmbSigningRequired = true, RequireSmbSigning = true, RequireSmbEncryption = true,
                AllowedSmbCiphers = "AES-128-GCM", AllowedSmbSigningAlgorithms = "AES-GMAC" },
            new CryptoPolicy { Name = "WireGuard", Protocol = PolicyProtocol.WireGuard,
                AllowedVpnCiphers = "ChaCha20-Poly1305",
                AllowedVpnKeyExchanges = "Curve25519", MinimumVpnKeyBits = 256 },
            new CryptoPolicy { Name = "VPN authentication",
                Protocol = PolicyProtocol.WireGuard, RequireVpnAuthentication = true },
            new CryptoPolicy { Name = "IKE", Protocol = PolicyProtocol.IkeV2, AllowedVpnCiphers = "AES-GCM-16",
                AllowedVpnKeyExchanges = "Curve25519", MinimumVpnKeyBits = 256 },
            new CryptoPolicy { Name = "OpenVPN control", Protocol = PolicyProtocol.OpenVpn,
                AllowedOpenVpnControlCiphers = "0x1302" },
            new CryptoPolicy { Name = "OpenVPN data", Protocol = PolicyProtocol.OpenVpn,
                AllowedVpnCiphers = "AES-256-GCM", RequireVpnAuthentication = true },
            new CryptoPolicy { Name = "TLS", RequirePostQuantumKeyExchange = false, RequireEndpointCompletion = false }
        };
        var policyFile = Path.Combine(output, "protocol-policies.config");
        new XDocument(new XElement("cipherazzi", new XElement("viewer", new XAttribute("analyticsMinutes", 0)),
            new XElement("policies", policies.Select(policy => policy.ToXml())))).Save(policyFile);
        var sourceDatabase = DatabaseSource.Sqlite(path);
        var evaluator = PolicyEvaluator.Load(policyFile);
        var results = new Dictionary<string, List<PolicyResult>>();
        command.Parameters.Clear();
        command.CommandText = """
            SELECT c.*,c.id AS policy_observation_id,c.ech_offered AS policy_ech_offered,c.tls_name AS policy_protocol,
                '' AS policy_certificate_facts,c.crypto_json AS metadata_json,s.computer_name AS computer
            FROM connections c JOIN capture_sessions s ON s.id=c.run_id
            """;
        using (var reader = command.ExecuteReader())
            while (reader.Read())
                results.Add(reader.GetString(reader.GetOrdinal("sni")), evaluator.Evaluate(
                    PolicyEvaluator.ConnectionEvidence(reader, reader.GetString(reader.GetOrdinal("computer")))));
        var checks = new List<string>();
        void Check(bool condition, string text)
        {
            if (!condition)
                throw new InvalidOperationException(text);
            checks.Add(text);
        }
        foreach (var (name, status) in new[]
        {
            ("ssh-good", "Pass"), ("ssh-weak", "Violation"), ("ssh-offers", "Insufficient evidence"),
            ("smb-good", "Pass"), ("smb-capability", "Insufficient evidence"), ("smb-weak", "Violation"),
            ("ike-good", "Pass"), ("ike-weak", "Violation"), ("ike-offers", "Insufficient evidence"),
            ("openvpn-good", "Pass"), ("openvpn-weak", "Violation"),
                ("openvpn-offers", "Insufficient evidence"), ("tls", "Pass")
        })
            Check(results[name][0].Status == status, name + " retains its observed policy outcome");
        Check(results["wireguard"][0].Status == "Pass" && results["wireguard"][1].Status == "Insufficient evidence",
            "WireGuard's fixed algorithms do not establish tunnel authentication");
        Check(results["openvpn-good"][1].Status == "Insufficient evidence",
            "OpenVPN control TLS does not establish the data-channel cipher or VPN authentication");
        var query = new Query("", "", false, PageCursor.Newest);
        var snapshot = PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application",
            policies, CancellationToken.None);
        var displayed = Database.Read(sourceDatabase, query, CancellationToken.None).Rows;
        var smb = displayed.Single(row => row.Value("Sni") == "smb-good").Properties;
        Check(smb.Any(item => item.Value == "AES-128-GCM (0x0002)") &&
            smb.Any(item => item.Value == "AES-GMAC (0x0002)") &&
            smb.Any(item => item.Value == "SMB 3.1.1 (0x0311)"),
            "The inspector interprets the same SMB identifier in its negotiation context");
        Check(displayed.Single(row => row.Value("Sni") == "postgresql").Value("Findings")
                .Contains("Plaintext PostgreSQL password observed", StringComparison.Ordinal) &&
            displayed.Single(row => row.Value("Sni") == "mysql").Value("Findings")
                .Contains("Plaintext MySQL password observed", StringComparison.Ordinal),
            "Cleartext database passwords appear in connection findings");
        Check(snapshot.Total == 1 && snapshot.PolicyObservations == fixtures.Length - 3 &&
            results["postgresql"].Count == 0 && results["mysql"].Count == 0 && results["ipsec"].Count == 0,
            "Protocol policies evaluate all applicable observations without changing TLS readiness denominators");
        Check(snapshot.Policies.Single(policy => policy.Name == "SSH") is { Pass: 1, Violations: 1, Insufficient: 1 } &&
            snapshot.Policies.Single(policy => policy.Name == "SMB") is { Pass: 1, Violations: 1, Insufficient: 1 },
            "Viewer policy summaries preserve every protocol result");
        var example = snapshot.Policies.Single(policy => policy.Name == "SSH").Examples.First();
        var focus = query with
        {
            Conditions = [new(ObservationField.CaptureId, FilterComparison.Equals, example.RunId),
                new(ObservationField.FlowId, FilterComparison.Equals, example.FlowId.ToString())]
        };
        Check(Database.Read(sourceDatabase, focus, default).Rows.Single().Id == example.Id,
            "Policy evidence opens the exact captured flow");
        var policyOnly = PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application",
            policies, CancellationToken.None, includeReadiness: false);
        Check(policyOnly.Rows.Count == 0 && policyOnly.Coverage.Count == 0 &&
            policyOnly.PolicyObservations == snapshot.PolicyObservations &&
            JsonSerializer.Serialize(policyOnly.Policies) == JsonSerializer.Serialize(snapshot.Policies),
            "Policy-only reads preserve outcomes and examples without readiness or coverage aggregation");
        var smbOnly = PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application",
            policies.Where(policy => policy.Protocol == PolicyProtocol.Smb).ToArray(), CancellationToken.None,
            includeReadiness: false);
        Check(smbOnly.PolicyObservations == 3 && smbOnly.Policies.Single().Violations == 1,
            "Protocol-specific policy reads exclude unrelated observations");
        Check(PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application", [],
            CancellationToken.None, includeReadiness: false).PolicyObservations == 0,
            "An empty policy scope does not assess observations");
        // The same TLS version can have different encryption and exchange outcomes.
        command.Parameters.Clear();
        command.CommandText = """
            UPDATE connections SET cipher_id=49199,key_bits=128,key_exchange='ECDHE_RSA' WHERE sni='tls'
            """;
        command.ExecuteNonQuery();
        var cipherRule = policies[^1].Clone();
        cipherRule.AllowedTlsCiphers = "0xc02f";
        cipherRule.MinimumTlsKeyBits = 128;
        cipherRule.RequireForwardSecrecy = true;
        PolicySummary CipherResult() => PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application",
            [cipherRule], CancellationToken.None).Policies.Single();
        Check(CipherResult().Pass == 1, "Approved selected suite and ephemeral exchange pass");
        command.CommandText = "UPDATE connections SET cipher_id=47,key_bits=128,key_exchange='RSA' WHERE sni='tls'";
        command.ExecuteNonQuery();
        cipherRule.MinimumTlsKeyBits = 256;
        cipherRule.ProhibitedTlsCiphers = "TLS_RSA_WITH_AES_128_CBC_SHA";
        Check(CipherResult() is { Violations: 1, Issues.Count: 3 }, "Cipher, key bits and exchange fail independently");
        command.CommandText = "UPDATE connections SET cipher_id=NULL,key_bits=NULL,key_exchange='' WHERE sni='tls'";
        command.ExecuteNonQuery();
        Check(CipherResult().Insufficient == 1, "Missing selections cannot satisfy cipher requirements");

        // Evaluate names from a file against packet signatures and certificate OIDs.
        var named = CryptoPolicy.FromXml(XElement.Parse("""
            <policy name="Authentication" requirePostQuantumKeyExchange="false" requireEndpointCompletion="false"
                allowedServerSignatures="ecdsa_secp256r1_sha256" allowedClientSignatures="rsa_pss_rsae_sha256"
                allowedCertificateKeys="EC,1.2.3.4" allowedCertificateSignatures="ECDSA-SHA256"/>
            """));
        var signed = new FlowEvidence { Tls = 771 }.Decode("""
            {"handshake_signature":"ecdsa_secp256r1_sha256","client_handshake_signature":"rsa_pss_rsae_sha256"}
            """, "server|1.2.840.10045.2.1|1.2.840.10045.4.3.2|Classical|Classical", "", "");
        Check(new PolicyEvaluator([named]).Evaluate(signed).Single().Status == PolicyResult.Pass,
            "Named handshake and certificate requirements accept matching identifiers");
        named.AllowedClientSignatures = "ed25519";
        named.AllowedCertificateKeys = "RSA";
        Check(new PolicyEvaluator([named]).Evaluate(signed).Single() is { Status: PolicyResult.Violation,
            Issues.Count: 2 }, "Signature and key mismatches remain independent");
        foreach (var invalid in new[] { "x25519", "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256 (0x1302)" })
        {
            named.AllowedTlsCiphers = invalid;
            named.ProhibitedTlsCiphers = "4865";
            var rejected = false;
            try { named.Validate(); }
            catch (InvalidDataException) { rejected = true; }
            Check(rejected, $"Rejected a wrong registry or contradictory cipher selection for {invalid}");
        }

        // Keep negotiated versions, suites and groups together in one scoped assessment.
        var alternatives = CryptoPolicy.FromXml(XElement.Parse("""
            <policy name="Approved TLS" process="policy-client" processRole="Client">
              <tls minimumTls="TLS 1.2" exactTls="true"
                allowedTlsCiphers="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" allowedGroups="secp256r1" />
              <tls minimumTls="TLS 1.3" exactTls="true" allowedTlsCiphers="tls_aes_128_gcm_sha256,0x1302"
                allowedGroups="X25519" />
            </policy>
            """));
        var tlsFile = Path.Combine(output, "tls-sets.config");
        new XDocument(new XElement("cipherazzi", new XElement("policies", alternatives.ToXml()))).Save(tlsFile);
        var approved = PolicyEvaluator.Load(tlsFile);
        var edited = approved.Policies.Single();
        edited.TlsAlternatives.Single().AllowedGroups = "23";
        Check(approved.Fingerprint != new PolicyEvaluator([edited]).Fingerprint &&
            approved.Policies.Single().TlsAlternatives.Single().AllowedGroups == "X25519",
            "Editing an alternative changes the policy fingerprint without altering the active evaluator");
        foreach (var (version, cipher, group, expected) in new[]
        {
            (771, 0xc02f, 23, PolicyResult.Pass), (772, 0x1301, 29, PolicyResult.Pass),
            (772, 0x1302, 29, PolicyResult.Pass), (771, 0x1301, 29, PolicyResult.Violation),
            (772, 0xc02f, 23, PolicyResult.Violation), (772, 0x1301, 23, PolicyResult.Violation),
            (770, 0xc02f, 23, PolicyResult.Violation), (772, -1, 29, PolicyResult.Insufficient),
            (0, 0xc02f, 23, PolicyResult.Insufficient), (0, 0x1301, 23, PolicyResult.Violation)
        })
        {
            var flow = new FlowEvidence { ClientProcess = "policy-client", Tls = version, CipherId = cipher }
                .Decode($$"""{"selected_group_id":{{group}}}""", "", "", "");
            var result = approved.Evaluate(flow).Single();
            Check(result.Status == expected && result.Issues.All(issue => issue.Status == expected) &&
                approved.Evaluate(flow with { ClientProcess = "other" }).Count == 0,
                $"TLS {version} with cipher {cipher} and group {group} yields one scoped {expected} result");
        }

        var quic = new FlowEvidence { ClientProcess = "policy-client", CipherId = 0x1301 }
            .Decode("""{"transport":"QUIC","selected_group_id":29}""", "", "", "");
        var minimum = approved.Policies.Single();
        minimum.TlsAlternatives.Single().ExactTls = false;
        Check(approved.Evaluate(quic).Single().Status == PolicyResult.Insufficient &&
            new PolicyEvaluator([minimum]).Evaluate(quic).Single().Status == PolicyResult.Pass,
            "QUIC without a reported version establishes a minimum but cannot prove an exact version");

        // An overlapping set can pass or need evidence independently of a rejected combination.
        alternatives.TlsAlternatives.Add(new()
        {
            MinimumTls = CryptoPolicy.Tls13Version, ExactTls = true, AllowedTlsCiphers = "0x1302",
            AllowedGroups = "23", AllowedServerSignatures = "0x0804"
        });
        var overlapping = new PolicyEvaluator([alternatives]);
        var partialFlow = new FlowEvidence { ClientProcess = "policy-client", Tls = 772, CipherId = 0x1302 }
            .Decode("""{"selected_group_id":23}""", "", "", "");
        var uncertain = overlapping.Evaluate(partialFlow).Single();
        Check(uncertain.Status == PolicyResult.Insufficient && uncertain.Issues.Single().Message.Contains("Set 3"),
            "A viable alternative with missing signatures prevents a false violation");
        partialFlow.ServerSignatureIds.Add(0x0804);
        Check(overlapping.Evaluate(partialFlow).Single() is { Status: PolicyResult.Pass, Issues.Count: 0 },
            "A complete alternative passes without findings from other sets");
        command.CommandText = """
            UPDATE connections SET tls_version=772,tls_name='TLS 1.3',cipher_id=4865,
                crypto_json='{"protocol":"TLS","selected_group_id":29}' WHERE sni='tls';
            """ + DatabaseSource.RebuildEvidenceColumns;
        command.ExecuteNonQuery();
        var report = Path.Combine(output, "tls-sets.jsonl");
        Check(PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application", approved.Policies,
            CancellationToken.None).Policies.Single() is { Applicable: 1, Pass: 1, Issues.Count: 0 } &&
            ReportExport.Write(sourceDatabase, query, ReportKind.Policies, report, approved.Policies, default) == 1 &&
            JsonDocument.Parse(File.ReadAllText(report)).RootElement.GetProperty("status").GetString() == "Pass",
            "A later TLS set contributes one pass to both the Viewer summary and the policy export");

        // A successful TLS selection does not make a login-only SQL session fully encrypted.
        command.CommandText = """
            UPDATE connections SET tls_version=771,tls_name='TLS 1.2',cipher_id=NULL,
                crypto_json='{"protocol":"TLS","tds_negotiated_encryption":"Login only"}'
            WHERE sni='tls'
            """;
        command.ExecuteNonQuery();
        var applicationPolicy = new CryptoPolicy { Name = "Application", Protocol = PolicyProtocol.Application };
        var applicationResults = PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application",
            [applicationPolicy, policies[^1]], CancellationToken.None);
        Check(applicationResults is { Total: 1, PolicyObservations: 3 } &&
            applicationResults.Policies[0].Violations == 3 && applicationResults.Policies[1].Pass == 1,
            "Application policies include plaintext database passwords and TDS nested under TLS exactly once");
        command.CommandText = "UPDATE connections SET state='client_hello_only' WHERE sni='tls'";
        command.ExecuteNonQuery();
        var partial = PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application",
            [applicationPolicy], CancellationToken.None);
        Check(partial.Rows.Single().UnknownKeyReasons().Single() == ("Incomplete Handshake", 1L),
            "An application upgrade preserves the reason for missing TLS key evidence");

        var scoped = policies[0].Clone();
        scoped.ProcessRole = PolicyEndpoint.Server;
        scoped.Process = "policy-client";
        Check(PqcInsights.Read(sourceDatabase, query, 0, long.MaxValue, "Client application", [scoped],
            CancellationToken.None).Policies.Single().Applicable == 0, "SSH scope respects the selected process role");
        Check(PqcInsights.Read(sourceDatabase, query with { Protocol = "SMB" }, 0, long.MaxValue, "Client application",
            policies, CancellationToken.None).PolicyObservations == 3,
            "Protocol filters apply to non-TLS policy evaluation");
        Check(PqcInsights.Read(sourceDatabase, query, 4000000, 5000000, "Client application", policies,
            CancellationToken.None).PolicyObservations == 2, "Time boundaries apply to protocol policy observations");
        File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(new { checks, results },
            new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine($"Protocol policies: {checks.Count} checks passed.");
    }
    // Use a lab journal with successful peer reports and independent handshakes for each VPN protocol.
    public static async Task VerifyVpnAsync(string[] args)
    {
        var output = Path.GetFullPath(args[1]);
        Directory.CreateDirectory(output);
        var path = Path.Combine(output, "vpn.db");
        LabDatabase.CopySqlite(args[0], path).Dispose();
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var results = new List<object>();
        var policies = new[]
        {
            new CryptoPolicy { Name = "WireGuard", Protocol = PolicyProtocol.WireGuard },
            new CryptoPolicy { Name = "IKEv2", Protocol = PolicyProtocol.IkeV2 },
            new CryptoPolicy { Name = "OpenVPN", Protocol = PolicyProtocol.OpenVpn }
        };
        foreach (var policy in policies)
        {
            policy.RequireVpnAuthentication = true;
            policy.MinimumVpnKeyBits = 128;
        }

        // Every packet remains unverified, including when the same peer has an authenticated endpoint report.
        string[] Verify(DatabaseSource source)
        {
            var evidence = new List<string>();
            foreach (var policy in policies)
            {
                var query = new Query("", policy.Name, false, PageCursor.Newest);
                var packets = Database.Read(source, query, deadline.Token);
                var reports = Insights.ReadEvents(source, query, long.MaxValue, "\uffff", 0, deadline.Token);
                LabDatabase.Require(!packets.HasMore && packets.Rows.Count > 0 && !reports.HasMore &&
                    reports.Rows.Count > 0 && reports.Rows.All(row => row.Kind == "VPN endpoint"),
                    $"Supply one page of {policy.Name} handshakes and endpoint reports.");
                var snapshot = PqcInsights.Read(source, query, 0, long.MaxValue, "Client application",
                    policies, deadline.Token);
                var summary = snapshot.Policies.Single(item => item.Name == policy.Name);
                LabDatabase.Require(snapshot.Total == 0 && snapshot.PolicyObservations == summary.Applicable &&
                    summary.Pass == reports.Rows.Count && summary.Insufficient == packets.Rows.Count &&
                    summary.Violations == 0 && summary.Examples.All(item => item.EndpointEventId.Length == 0),
                    $"{source.Provider} lost the distinction between {policy.Name} packets and peer assertions.");
                evidence.AddRange(packets.Rows.Select(row =>
                    $"{policy.Name}|{row.Value("Transport")}|{row.Value("State")}"));
                evidence.AddRange(reports.Rows.Select(row => $"{policy.Name}|{row.Id}|{row.Cipher}"));
                results.Add(new { provider = source.Provider.ToString(), protocol = policy.Name,
                    summary.Applicable, summary.Pass, summary.Insufficient });
            }
            return evidence.Order(StringComparer.Ordinal).ToArray();
        }

        // Compare the same journal through each live provider, including the identities of unassociated reports.
        var expected = Verify(DatabaseSource.Sqlite(path));
        foreach (var (provider, variable) in new[] { ("sqlserver", "CIPHERAZZI_SQLSERVER"),
            ("postgresql", "CIPHERAZZI_POSTGRESQL") })
        {
            var target = LabDatabase.CreateServerDatabase(DatabaseSource.FromEnvironment(provider, variable),
                "CipherazziVpn_" + Guid.NewGuid().ToString("N")[..10]);
            try
            {
                await Replication.InitializeAsync(target, deadline.Token);
                while ((await Replication.SyncAsync(path, target, deadline.Token)).More) { }
                LabDatabase.Require(Verify(target).SequenceEqual(expected),
                    $"{provider} changed the captured VPN evidence.");
            }
            finally
            {
                LabDatabase.DropServerDatabase(target);
            }
        }
        File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(results,
            new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine("VPN packet and endpoint policies passed for SQLite, SQL Server, and PostgreSQL.");
    }
}

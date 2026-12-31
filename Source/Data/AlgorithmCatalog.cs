using static Cipherazzi.Data.CryptoPolicy;

namespace Cipherazzi.Data;

public sealed record Algorithm(string Name, string Identifier, int MinimumTls = 0, int MaximumTls = int.MaxValue,
    bool ClientOnly = false)
{
    public override string ToString() => $"{Name} ({Identifier})";

    public bool AppliesTo(int minimum, bool exact, bool client) =>
        (!ClientOnly || client) && MaximumTls >= minimum && (!exact || MinimumTls <= minimum);
}

public sealed class AlgorithmCatalog
{
    public static readonly AlgorithmCatalog Ciphers = new();
    public static readonly AlgorithmCatalog Groups = new();
    public static readonly AlgorithmCatalog Signatures = new();
    public static readonly AlgorithmCatalog CertificateKeys = new();
    public static readonly AlgorithmCatalog CertificateSignatures = new();
    public static readonly AlgorithmCatalog SmbCiphers = new();
    public static readonly AlgorithmCatalog SmbSigning = new();

    private readonly List<Algorithm> entries = [];
    private readonly Dictionary<string, Algorithm> lookup = new(StringComparer.OrdinalIgnoreCase);
    public IEnumerable<Algorithm> Entries => entries;

    private AlgorithmCatalog() { }

    private void Add(Algorithm algorithm)
    {
        // A label copied from the inspector is valid only when its name and identifier agree.
        entries.Add(algorithm);
        lookup.Add(algorithm.Name, algorithm);
        lookup.Add(algorithm.Identifier, algorithm);
        lookup.Add(algorithm.ToString(), algorithm);
    }

    // Wire IDs are scoped to their registry. Certificate OIDs stay in dotted form.
    public Algorithm? Find(string value)
    {
        if (lookup.TryGetValue(value, out var algorithm))
            return algorithm;
        return AlgorithmId(value) is >= 0 and <= ushort.MaxValue and var id ?
            lookup.GetValueOrDefault($"0x{id:X4}") : null;
    }

    public string Describe(string value) => Find(value)?.ToString() ?? value;

    // Display names alongside recorded identifiers without changing the source evidence or its order.
    internal static string DescribeField(string field, string value)
    {
        if (value.Length == 0)
            return value;
        var catalog = field switch
        {
            "cipher_id" when value == "0" => null,
            "cipher_id" or "cipher_ids" => Ciphers,
            "group_id" or "selected_group_id" or "group_ids" => Groups,
            "signature_ids" or "certificate_signature_ids" or "signature_scheme" or "local_signature_scheme" or
                "handshake_signature_id" or "local_handshake_signature_id" => Signatures,
            "public_key_oid" => CertificateKeys,
            "signature_oid" => CertificateSignatures,
            "smb_selected_cipher" or "smb_offered_ciphers" => SmbCiphers,
            "smb_selected_signing_algorithm" or "smb_offered_signing_algorithms" => SmbSigning,
            _ => null
        };
        if (catalog != null)
            return catalog.Describe(value);
        if (field == "extension_ids" && ExtensionName(AlgorithmId(value)) is { } extension)
            return $"{extension} ({value})";
        if (field is "smb_selected_dialect" or "smb_offered_dialects" &&
            AlgorithmId(value) is > 0 and var dialect && SmbDialectConverter.Dialects.TryGetValue(dialect, out var smb))
            return $"{smb} ({value})";
        if (field is "tls_version" or "legacy_version" or "selected_version" or "offered_version_ids" &&
            TlsVersionConverter.Versions.TryGetValue(AlgorithmId(value), out var tls))
            return $"{tls} ({value})";
        return value;
    }

    // Friendly names for IANA TLS ExtensionType assignments and the GREASE values reserved by RFC 8701.
    private static string? ExtensionName(int id) => id switch
    {
        0 => "Server Name", 1 => "Maximum Fragment Length", 2 => "Client Certificate URL",
        3 => "Trusted CA Keys", 4 => "Truncated HMAC", 5 => "Status Request",
        6 => "User Mapping", 7 => "Client Authorization", 8 => "Server Authorization",
        9 => "Certificate Type", 10 => "Supported Groups", 11 => "EC Point Formats",
        12 => "SRP", 13 => "Signature Algorithms", 14 => "Use SRTP", 15 => "Heartbeat",
        16 => "ALPN", 17 => "Status Request v2", 18 => "Signed Certificate Timestamp",
        19 => "Client Certificate Type", 20 => "Server Certificate Type", 21 => "Padding",
        22 => "Encrypt Then MAC", 23 => "Extended Master Secret", 24 => "Token Binding",
        25 => "Cached Information", 26 => "TLS LTS", 27 => "Certificate Compression",
        28 => "Record Size Limit", 29 => "PWD Protect", 30 => "PWD Clear", 31 => "Password Salt",
        32 => "Ticket Pinning", 33 => "Certificate with External PSK", 34 => "Delegated Credential",
        35 => "Session Ticket", 36 => "TLMSP", 37 => "TLMSP Proxying", 38 => "TLMSP Delegate",
        39 => "Supported EKT Ciphers", 41 => "Pre-Shared Key", 42 => "Early Data",
        43 => "Supported Versions", 44 => "Cookie", 45 => "PSK Key Exchange Modes",
        47 => "Certificate Authorities", 48 => "OID Filters", 49 => "Post-Handshake Authentication",
        50 => "Certificate Signature Algorithms", 51 => "Key Share", 52 => "Transparency Information",
        53 => "Connection ID (Deprecated)", 54 => "Connection ID", 55 => "External ID Hash",
        56 => "External Session ID", 57 => "QUIC Transport Parameters", 58 => "Ticket Request",
        59 => "DNSSEC Chain", 60 => "Sequence Number Encryption Algorithms", 61 => "RRC",
        62 => "TLS Flags", 63 => "DANE Client ID", 0xCA34 => "Trust Anchors",
        0xFD00 => "ECH Outer Extensions", 0xFE0D => "Encrypted Client Hello", 0xFF01 => "Renegotiation Info",
        _ when (id & 0x0F0F) == 0x0A0A && (id >> 8) == (id & 0xFF) => "GREASE",
        _ => null
    };

    internal int Id(string value) => AlgorithmId(lookup.GetValueOrDefault(value)?.Identifier ?? value);

    internal HashSet<int> Ids(string value)
    {
        var result = new HashSet<int>();
        foreach (var part in Parts(value))
        {
            var id = Id(part);
            if (id is < 0 or > ushort.MaxValue)
                throw new InvalidDataException($"Unknown algorithm '{part}'. Choose a name or enter a 16-bit ID.");
            result.Add(id);
        }
        return result;
    }

    internal HashSet<string> Oids(string value)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var part in Parts(value))
        {
            var oid = lookup.GetValueOrDefault(part)?.Identifier ?? part;
            if (oid.Length > 128 || !oid.Contains('.') || oid.StartsWith('.') || oid.EndsWith('.') ||
                oid.Contains("..") || oid.Any(c => c != '.' && !char.IsAsciiDigit(c)))
                throw new InvalidDataException($"Unknown certificate algorithm '{part}'. Choose a name or an OID.");
            result.Add(oid);
        }
        return result;
    }

    static AlgorithmCatalog()
    {
        // Read the same ID/name pairs compiled into the Collector, including draft and legacy names.
        using var reader = new StreamReader(typeof(AlgorithmCatalog).Assembly
            .GetManifestResourceStream("Cipherazzi.Data.TlsRegistry")!);
        AlgorithmCatalog? catalog = null;
        while (reader.ReadLine() is { } line)
        {
            if (line.EndsWith(" CipherNames[]", StringComparison.Ordinal))
                catalog = Ciphers;
            else if (line.EndsWith(" GroupNames[]", StringComparison.Ordinal))
                catalog = Groups;
            else if (line.EndsWith(" SignatureNames[]", StringComparison.Ordinal))
                catalog = Signatures;
            else if (line.EndsWith(" LegacyCiphers[]", StringComparison.Ordinal))
                catalog = Ciphers;
            else if (line.TrimStart().StartsWith("{0x", StringComparison.Ordinal))
            {
                var parts = line.Split(['{', ',', '"'], StringSplitOptions.RemoveEmptyEntries |
                    StringSplitOptions.TrimEntries);
                var id = AlgorithmId(parts[0]);
                catalog!.Add(catalog.TlsAlgorithm(id, parts[1]));
            }
        }

        // Certificate checks cover the presented chain independently of the negotiated handshake scheme.
        CertificateKeys.Add(new("RSA", "1.2.840.113549.1.1.1"));
        CertificateKeys.Add(new("EC", "1.2.840.10045.2.1"));
        CertificateKeys.Add(new("DSA", "1.2.840.10040.4.1"));
        CertificateSignatures.Add(new("RSA-SHA1", "1.2.840.113549.1.1.5"));
        CertificateSignatures.Add(new("RSA-SHA256", "1.2.840.113549.1.1.11"));
        CertificateSignatures.Add(new("RSA-SHA384", "1.2.840.113549.1.1.12"));
        CertificateSignatures.Add(new("RSA-SHA512", "1.2.840.113549.1.1.13"));
        CertificateSignatures.Add(new("ECDSA-SHA1", "1.2.840.10045.4.1"));
        CertificateSignatures.Add(new("ECDSA-SHA256", "1.2.840.10045.4.3.2"));
        CertificateSignatures.Add(new("ECDSA-SHA384", "1.2.840.10045.4.3.3"));
        CertificateSignatures.Add(new("ECDSA-SHA512", "1.2.840.10045.4.3.4"));
        CertificateSignatures.Add(new("DSA-SHA1", "1.2.840.10040.4.3"));
        CertificateSignatures.Add(new("DSA-SHA256", "2.16.840.1.101.3.4.3.2"));
        foreach (var certificates in new[] { CertificateKeys, CertificateSignatures })
        {
            certificates.Add(new("RSA-PSS", "1.2.840.113549.1.1.10"));
            certificates.Add(new("Ed25519", "1.3.101.112"));
            certificates.Add(new("Ed448", "1.3.101.113"));
            string[] pq = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
                "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
                "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
                "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"];
            foreach (var (index, name) in pq.Index())
                certificates.Add(new(name, $"2.16.840.1.101.3.4.3.{17 + index}"));
        }

        SmbCiphers.Add(new("AES-128-CCM", "0x0001"));
        SmbCiphers.Add(new("AES-128-GCM", "0x0002"));
        SmbCiphers.Add(new("AES-256-CCM", "0x0003"));
        SmbCiphers.Add(new("AES-256-GCM", "0x0004"));
        SmbSigning.Add(new("HMAC-SHA256", "0x0000"));
        SmbSigning.Add(new("AES-CMAC", "0x0001"));
        SmbSigning.Add(new("AES-GMAC", "0x0002"));
    }

    private Algorithm TlsAlgorithm(int id, string name)
    {
        var code = $"0x{id:X4}";
        if (this == Ciphers)
        {
            if (id > ushort.MaxValue)
                return new(name, $"0x{id:X6}", MaximumTls: 0);

            // Signaling values and the initial null state are never negotiated suites.
            if (id is 0 or 0x00ff or 0x5600)
                return new(name, code, MaximumTls: 0);
            if (id is >= 0x006e and <= 0x0071 or 0x00c6 or 0x00c7 or >= 0x1301 and <= 0x1307 or
                0xc0b4 or 0xc0b5 or >= 0xc103 and <= 0xc106)
                return new(name, code, Tls13Version);
            var minimum = id switch
            {
                <= 0x001b => Ssl30Version,
                >= 0x003b and <= 0x0040 or >= 0x0067 and <= 0x006d or >= 0x009c and <= 0x00c5 or
                    >= 0xc023 and <= 0xc032 or 0xc037 or 0xc038 or >= 0xc03a => Tls12Version,
                _ => Tls10Version
            };
            return new(name, code, minimum, name.Contains("_EXPORT_") ? Tls10Version : Tls12Version);
        }
        if (this == Groups)
        {
            return id switch
            {
                0xff01 or 0xff02 => new(name, code, MaximumTls: 0),
                <= 22 or 26 or 27 or 28 => new(name, code, Tls10Version, Tls12Version),
                31 or 32 or 33 or 41 or >= 0x0200 => new(name, code, Tls13Version),
                >= 34 and <= 40 or >= 0x0100 => new(name, code, Tls12Version),
                _ => new(name, code, Tls10Version)
            };
        }

        // Signature schemes describe handshake signatures, distinct from signatures on certificates.
        return id switch
        {
            0x0420 or 0x0520 or 0x0620 => new(name, code, Tls13Version, ClientOnly: true),
            0x0403 or 0x0503 or 0x0603 or >= 0x0804 and <= 0x080b => new(name, code, Tls12Version),
            < 0x0700 => new(name, code, Tls12Version, Tls12Version),
            _ => new(name, code, Tls13Version)
        };
    }
}

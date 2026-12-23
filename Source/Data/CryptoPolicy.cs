using System.ComponentModel;
using System.Globalization;
using System.IO.Enumeration;
using System.Reflection;
using System.Text.Json;
using System.Xml.Linq;

namespace Cipherazzi.Data;

public enum PolicyEndpoint { Either, Client, Server }
public enum PolicyCertificateRole { Server, Client, Both }
[TypeConverter(typeof(PolicyProtocolConverter))]
public enum PolicyProtocol { Tls, Ssh, Smb, WireGuard, IkeV2, OpenVpn, Ldap, Application, Identity }

public class TlsRequirements
{
    [Category("Allowed TLS Settings"), DisplayName("TLS Version"), TypeConverter(typeof(TlsVersionConverter)),
        Description("Minimum unless Exact Version is on.")]
    public int MinimumTls { get; set; } = CryptoPolicy.Tls12Version;
    [Category("Allowed TLS Settings"), DisplayName("Exact Version"),
        Description("Accept only the selected TLS version.")]
    public bool ExactTls { get; set; }
    [Category("Allowed TLS Settings"), DisplayName("Allow Cipher IDs"),
        Description("Enter IDs like 0x1301,0x1302 or leave blank for any.")]
    public string AllowedTlsCiphers { get; set; } = "";
    [Category("Allowed TLS Settings"), DisplayName("Block Cipher IDs"),
        Description("Block negotiated suites by ID, ignoring offers.")]
    public string ProhibitedTlsCiphers { get; set; } = "";
    [Category("Allowed TLS Settings"), DisplayName("Min. Key Bits"),
        Description("Minimum symmetric key size. Zero skips this check.")]
    public int MinimumTlsKeyBits { get; set; }
    [Category("Key Establishment"), DisplayName("Require PQ Keys"),
        Description("Require post-quantum or hybrid key establishment for matching connections.")]
    public bool RequirePostQuantumKeyExchange { get; set; }
    [Category("Key Establishment"), DisplayName("Standardized"),
        Description("Require a standardized PQ group when a PQ group is selected.")]
    public bool RequireStandardizedPqGroup { get; set; }
    [Category("Key Establishment"), DisplayName("Group IDs"),
        Description("Comma-separated TLS group IDs, decimal or 0x hexadecimal. Empty permits any.")]
    public string AllowedGroups { get; set; } = "";
    [Category("Key Establishment"), DisplayName("Forward Secrecy"),
        Description("Require an ephemeral key exchange. A selected PSK alone is insufficient.")]
    public bool RequireForwardSecrecy { get; set; }
    [Category("Authentication"), DisplayName("PQ Server Signature"),
        Description("Require fully post-quantum server authentication during the handshake.")]
    public bool RequirePostQuantumServerAuthentication { get; set; }
    [Category("Authentication"), DisplayName("PQ Client Signature"),
        Description("Require fully post-quantum client authentication during the handshake.")]
    public bool RequirePostQuantumClientAuthentication { get; set; }
    [Category("Authentication"), DisplayName("Server Signature IDs"),
        Description("Comma-separated server CertificateVerify scheme IDs. Empty permits any.")]
    public string AllowedServerSignatures { get; set; } = "";
    [Category("Authentication"), DisplayName("Client Signature IDs"),
        Description("Comma-separated client CertificateVerify scheme IDs. Empty permits any.")]
    public string AllowedClientSignatures { get; set; } = "";
    [Category("Certificates"), DisplayName("Certificate Role"),
        Description("Apply certificate requirements to the server, the client or both.")]
    public PolicyCertificateRole CertificateRole { get; set; } = PolicyCertificateRole.Server;
    [Category("Certificates"), DisplayName("Require Evidence"),
        Description("Evaluate the certificates presented in the selected role; trust is separate.")]
    public bool RequireCertificateEvidence { get; set; }
    [Category("Certificates"), DisplayName("PQ Chain Signatures"),
        Description("Require PQ signatures on every observed certificate in the selected role.")]
    public bool RequirePostQuantumCertificateSignatures { get; set; }
    [Category("Certificates"), DisplayName("Public-Key OIDs"),
        Description("Comma-separated public-key algorithm OIDs. Empty permits any.")]
    public string AllowedCertificateKeys { get; set; } = "";
    [Category("Certificates"), DisplayName("Signature OIDs"),
        Description("Comma-separated certificate signature OIDs. Empty permits any.")]
    public string AllowedCertificateSignatures { get; set; } = "";
    [Category("Evidence"), DisplayName("Confirm Completion"),
        Description("Require an endpoint report confirming that the handshake completed successfully.")]
    public bool RequireEndpointCompletion { get; set; }
    [Category("Evidence"), DisplayName("Verify Peer"),
        Description("Require the reporting endpoint to state that peer verification succeeded.")]
    public bool RequirePeerVerification { get; set; }

    public string VersionLabel() => TlsVersionConverter.Name(MinimumTls) + (ExactTls ? "" : "+");

    internal static readonly PropertyInfo[] Properties = typeof(TlsRequirements).GetProperties();

    // Copy only the requirements, even when the first set belongs to a scoped policy.
    public void CopyTo(TlsRequirements target)
    {
        foreach (var property in Properties)
            property.SetValue(target, property.GetValue(this));
    }

    public TlsRequirements Copy()
    {
        var copy = new TlsRequirements();
        CopyTo(copy);
        return copy;
    }
}

public sealed class CryptoPolicy : TlsRequirements, ICustomTypeDescriptor
{
    public const int Ssl30Version = 0x0300;
    public const int Tls10Version = 0x0301;
    public const int Tls11Version = 0x0302;
    public const int Tls12Version = 0x0303;
    public const int Tls13Version = 0x0304;
    public const int Sha256HexLength = 64;
    private const int MaximumNameLength = 128;
    private const int MaximumScopeLength = 256;
    private const int MaximumKeyBits = 65536;
    private const int MaximumAlgorithmId = 65535;
    private const int MaximumOidLength = 128;
    private const int MaximumAlgorithmNameLength = 256;
    private const int MaximumAlgorithmListLength = 4096;
    private const int MaximumAlgorithmListEntries = 128;
    private const int Smb202Dialect = 0x0202;
    private const int Smb210Dialect = 0x0210;
    private const int Smb300Dialect = 0x0300;
    private const int Smb302Dialect = 0x0302;
    private const int Smb311Dialect = 0x0311;

    [Category("Identity"), Description("Every enabled policy whose scope matches is evaluated.")]
    public string Name { get; set; } = "PQC Migration";
    [Category("Identity"), Description("Evaluate this policy for matching observations. Clear to keep it inactive.")]
    public bool Enabled { get; set; } = true;
    [Category("Scope"), RefreshProperties(RefreshProperties.All),
        Description("Protocol assessed by this policy; TLS includes DTLS and QUIC TLS evidence.")]
    public PolicyProtocol Protocol { get; set; } = PolicyProtocol.Tls;
    [Category("Scope"), Description("Computer name; * and ? are case-insensitive wildcards.")]
    public string Computer { get; set; } = "*";
    [Category("Scope"), Description("Executable name or full path; * and ? are case-insensitive wildcards.")]
    public string Process { get; set; } = "*";
    [Category("Scope"), DisplayName("Server Name"),
        Description("Observed SNI, or destination address when SNI is absent. ECH names are outer names.")]
    public string ServerName { get; set; } = "*";
    [Category("Scope"), DisplayName("Process Role"),
        Description("Which local process is considered when matching the process scope.")]
    public PolicyEndpoint ProcessRole { get; set; } = PolicyEndpoint.Either;

    [Category("Server Identity"), DisplayName("First Use"),
        Description("Flag the first visible TLS or SSH key for a service in retained collector history.")]
    public bool FlagFirstKey { get; set; }
    [Category("Server Identity"), DisplayName("Key Changes"),
        Description("Compare TLS public keys and SSH host keys with the previous presentation on this service.")]
    public bool FlagKeyChanges { get; set; } = true;
    [Category("Server Identity"), DisplayName("Expected Keys"),
        Description("Comma-separated SHA-256 hashes of TLS SPKIs or SSH host keys. Expected rotations are allowed.")]
    public string ExpectedServerKeys { get; set; } = "";
    [Category("Server Identity"), DisplayName("Issuer Changes"),
        Description("Flag a change of the TLS leaf certificate issuer name, including same-key renewals.")]
    public bool FlagIssuerChanges { get; set; } = true;
    [Category("Server Identity"), DisplayName("Expiry Days"),
        Description("Flag leaf certificates expiring within this many days of observation. Zero disables the check.")]
    public int ExpiryWarningDays { get; set; } = 30;

    [Category("Application"), DisplayName("Encrypt All TDS"),
        Description("Require SQL Server PRELOGIN to select encryption for the entire session.")]
    public bool RequireFullTdsEncryption { get; set; } = true;
    [Category("Application"), DisplayName("Enhanced RDP"),
        Description("Reject Standard RDP Security when selected.")]
    public bool RequireEnhancedRdp { get; set; } = true;
    [Category("Application"), DisplayName("No LM/NTLMv1"),
        Description("Reject LM and NTLMv1 responses, including encapsulated exchanges.")]
    public bool RejectLegacyNtlm { get; set; } = true;
    [Category("Application"), DisplayName("Block RC4/DES"),
        Description("Reject Kerberos RC4 and DES encryption. Client offers alone do not trigger a violation.")]
    public bool RejectLegacyKerberos { get; set; } = true;
    [Category("Application"), DisplayName("Protect Logins"),
        Description("Flag credentials observed outside encryption, including logins before a TLS upgrade.")]
    public bool RejectCleartextLogins { get; set; } = true;
    [Category("SSH"), DisplayName("Key Exchanges"), Description("Approved SSH algorithm names, comma-separated.")]
    public string AllowedSshKeyExchanges { get; set; } = "";
    [Category("SSH"), DisplayName("Host Keys"),
        Description("Approved SSH host key algorithms, separated by commas. Leave empty to allow any.")]
    public string AllowedSshHostKeys { get; set; } = "";
    [Category("SSH"), DisplayName("Ciphers"), Description("Approved negotiated ciphers in both directions.")]
    public string AllowedSshCiphers { get; set; } = "";
    [Category("SSH"), DisplayName("MACs"), Description("Approved MACs in both directions; AEAD uses implicit-aead.")]
    public string AllowedSshMacs { get; set; } = "";
    [Category("SSH"), DisplayName("Min. Key Bits"),
        Description("Minimum SSH host key size in bits. Set to 0 to skip the size check.")]
    public int MinimumSshHostKeyBits { get; set; }
    [Category("SSH"), DisplayName("Fingerprints"),
        Description("SHA-256 fingerprints in hexadecimal, comma-separated; captured keys do not establish trust.")]
    public string AllowedSshHostKeyFingerprints { get; set; } = "";
    [Category("SMB"), DisplayName("Min. Dialect"),
        Description("SMB dialect ID in decimal: 514, 528, 768, 770, or 785; zero disables the requirement.")]
    public int MinimumSmbDialect { get; set; }
    [Category("SMB"), DisplayName("Signing Req."),
        Description("Require the server's negotiation to mandate signing; this does not prove signed traffic.")]
    public bool RequireSmbSigningRequired { get; set; }
    [Category("SMB"), DisplayName("Signed Frames"),
        Description("Require a captured SMB message with the signed flag; signatures are not verified.")]
    public bool RequireSmbSigning { get; set; }
    [Category("SMB"), DisplayName("Encryption"),
        Description("Require observed encrypted transform framing; authenticity is not verified.")]
    public bool RequireSmbEncryption { get; set; }
    [Category("SMB"), DisplayName("Encryption IDs"), Description("Approved selected SMB encryption context IDs.")]
    public string AllowedSmbCiphers { get; set; } = "";
    [Category("SMB"), DisplayName("Signing IDs"), Description("Approved selected SMB signing context IDs.")]
    public string AllowedSmbSigningAlgorithms { get; set; } = "";
    [Category("LDAP"), DisplayName("SASL Protection"),
        Description("Require signed or sealed LDAP messages after a successful bind outside TLS.")]
    public bool RequireLdapSaslProtection { get; set; }
    [Category("VPN"), DisplayName("Ciphers"),
        Description("Approved WireGuard/IKE SA_INIT encryption names. OpenVPN data ciphers need endpoint evidence.")]
    public string AllowedVpnCiphers { get; set; } = "";
    [Category("VPN"), DisplayName("Key Exchanges"),
        Description("Approved VPN key exchange names, separated by commas. Leave empty to allow any.")]
    public string AllowedVpnKeyExchanges { get; set; } = "";
    [Category("VPN"), DisplayName("Min. Key Bits"),
        Description("Minimum symmetric VPN key size in bits. Set to 0 to skip the size check.")]
    public int MinimumVpnKeyBits { get; set; }
    [Category("VPN"), DisplayName("Authenticated"),
        Description("Require verified VPN authentication evidence. Passive handshake messages leave this unknown.")]
    public bool RequireVpnAuthentication { get; set; }
    [Category("OpenVPN Control"), DisplayName("Minimum TLS"), TypeConverter(typeof(TlsVersionConverter)),
        Description("Minimum TLS version for the OpenVPN control channel.")]
    public int MinimumOpenVpnTls { get; set; } = Tls12Version;
    [Category("OpenVPN Control"), DisplayName("Ciphers"),
        Description("Approved selected TLS control-channel cipher names; independent of the encrypted data channel.")]
    public string AllowedOpenVpnControlCiphers { get; set; } = "";

    public const int MaximumTlsSets = 32;
    [Browsable(false)]
    public List<TlsRequirements> TlsAlternatives { get; private set; } = [];

    public CryptoPolicy()
    {
        RequirePostQuantumKeyExchange = true;
        RequireStandardizedPqGroup = true;
        RequireEndpointCompletion = true;
    }

    public IEnumerable<TlsRequirements> TlsSets() => TlsAlternatives.Prepend(this);

    public CryptoPolicy Clone()
    {
        var copy = (CryptoPolicy)MemberwiseClone();
        copy.TlsAlternatives = TlsAlternatives.ConvertAll(set => set.Copy());
        return copy;
    }

    // Present only requirements applicable to the selected protocol in the native property editor.
    AttributeCollection ICustomTypeDescriptor.GetAttributes() => TypeDescriptor.GetAttributes(this, true);
    string? ICustomTypeDescriptor.GetClassName() => TypeDescriptor.GetClassName(this, true);
    string? ICustomTypeDescriptor.GetComponentName() => TypeDescriptor.GetComponentName(this, true);
    TypeConverter ICustomTypeDescriptor.GetConverter() => TypeDescriptor.GetConverter(this, true);
    EventDescriptor? ICustomTypeDescriptor.GetDefaultEvent() => TypeDescriptor.GetDefaultEvent(this, true);
    PropertyDescriptor? ICustomTypeDescriptor.GetDefaultProperty() => Protocol == PolicyProtocol.Tls ?
        VisibleProperties(null)[nameof(MinimumTls)] : TypeDescriptor.GetDefaultProperty(this, true);
    object? ICustomTypeDescriptor.GetEditor(Type editorBaseType) =>
        TypeDescriptor.GetEditor(this, editorBaseType, true);
    EventDescriptorCollection ICustomTypeDescriptor.GetEvents() => TypeDescriptor.GetEvents(this, true);
    EventDescriptorCollection ICustomTypeDescriptor.GetEvents(Attribute[]? attributes) =>
        TypeDescriptor.GetEvents(this, attributes ?? [], true);
    object ICustomTypeDescriptor.GetPropertyOwner(PropertyDescriptor? descriptor) => this;
    PropertyDescriptorCollection ICustomTypeDescriptor.GetProperties() => VisibleProperties(null);
    PropertyDescriptorCollection ICustomTypeDescriptor.GetProperties(Attribute[]? attributes) =>
        VisibleProperties(attributes);

    private PropertyDescriptorCollection VisibleProperties(Attribute[]? attributes) => new(TypeDescriptor
        .GetProperties(this, attributes ?? [], true).Cast<PropertyDescriptor>().Where(property =>
            property.Category is "Identity" or "Scope" || Protocol switch
            {
                PolicyProtocol.Tls => TlsProperties.ContainsKey(AttributeName(property.Name)),
                PolicyProtocol.Identity => property.Category == "Server Identity",
                PolicyProtocol.Application => property.Category == "Application",
                PolicyProtocol.Ssh => property.Category == "SSH",
                PolicyProtocol.Smb => property.Category == "SMB",
                PolicyProtocol.Ldap => property.Category == "LDAP",
                PolicyProtocol.OpenVpn => property.Category is "VPN" or "OpenVPN Control",
                _ => property.Category == "VPN"
            }).Select(property => TlsAlternatives.Count > 0 && property.Name == nameof(Protocol) ?
                TypeDescriptor.CreateProperty(typeof(CryptoPolicy), property, ReadOnlyAttribute.Yes,
                    new DescriptionAttribute("Remove extra TLS sets to change the protocol.")) : property)
            .ToArray(), readOnly: true);

    internal string[] NamedAlgorithmLists() =>
        [AllowedSshKeyExchanges, AllowedSshHostKeys, AllowedSshCiphers, AllowedSshMacs,
            AllowedVpnCiphers, AllowedVpnKeyExchanges, AllowedOpenVpnControlCiphers];

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Name) || Name.Length > MaximumNameLength ||
            new[] { Computer, Process,
            ServerName }.Any(value => string.IsNullOrWhiteSpace(value) || value.Length > MaximumScopeLength))
            throw new InvalidDataException("Supply a policy name and scopes of at most 256 characters.");
        if (MinimumOpenVpnTls is < Ssl30Version or > Tls13Version ||
            !Enum.IsDefined(Protocol) || !Enum.IsDefined(ProcessRole))
            throw new InvalidDataException("Choose a supported protocol and endpoint role.");
        if (MinimumSshHostKeyBits is < 0 or > MaximumKeyBits || MinimumVpnKeyBits is < 0 or > MaximumKeyBits ||
            MinimumSmbDialect is not (0 or Smb202Dialect or Smb210Dialect or Smb300Dialect or Smb302Dialect or
                Smb311Dialect))
            throw new InvalidDataException("Choose a supported SMB dialect and key sizes between 0 and 65536 bits.");
        if (TlsAlternatives.Count >= MaximumTlsSets)
            throw new InvalidDataException($"A policy supports at most {MaximumTlsSets} TLS requirement sets.");
        if (TlsAlternatives.Count > 0 && Protocol != PolicyProtocol.Tls)
            throw new InvalidDataException("Only TLS policies support multiple TLS requirement sets.");
        foreach (var (index, set) in TlsSets().Index())
        {
            try
            {
                if (set.MinimumTls is < Ssl30Version or > Tls13Version || !Enum.IsDefined(set.CertificateRole) ||
                    set.MinimumTlsKeyBits is < 0 or > MaximumKeyBits)
                    throw new InvalidDataException("Choose a valid TLS version, certificate role and key size.");
                if (Ids(set.AllowedTlsCiphers).Overlaps(Ids(set.ProhibitedTlsCiphers)))
                    throw new InvalidDataException("A TLS cipher cannot be both allowed and prohibited.");
                _ = Ids(set.AllowedGroups);
                _ = Ids(set.AllowedServerSignatures);
                _ = Ids(set.AllowedClientSignatures);
                _ = Oids(set.AllowedCertificateKeys);
                _ = Oids(set.AllowedCertificateSignatures);
            }
            catch (InvalidDataException error)
            {
                throw new InvalidDataException($"{Name}, set {index + 1}: {error.Message}", error);
            }
        }
        _ = Ids(AllowedSmbCiphers);
        _ = Ids(AllowedSmbSigningAlgorithms);
        foreach (var value in NamedAlgorithmLists())
            _ = Names(value);
        if (ExpiryWarningDays is < 0 or > 36500)
            throw new InvalidDataException("Choose an expiration warning between 0 and 36500 days.");
        if (Names(AllowedSshHostKeyFingerprints).Concat(Names(ExpectedServerKeys)).Any(value =>
            value.Length != Sha256HexLength || value.Any(c => !Uri.IsHexDigit(c))))
            throw new InvalidDataException("Server key fingerprints must be hexadecimal SHA-256 values.");
    }

    internal static int AlgorithmId(string text)
    {
        var hex = text.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        return int.TryParse(hex ? text[2..] : text, hex ? NumberStyles.HexNumber : NumberStyles.None,
            CultureInfo.InvariantCulture, out var id) ? id : -1;
    }

    public static HashSet<int> Ids(string value)
    {
        var result = new HashSet<int>();
        foreach (var part in Parts(value))
        {
            var id = AlgorithmId(part);
            if (id is < 0 or > MaximumAlgorithmId)
                throw new InvalidDataException("Algorithm IDs must be between 0 and 65535, decimal or 0x hexadecimal.");
            result.Add(id);
        }
        return result;
    }

    public static HashSet<string> Oids(string value)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var part in Parts(value))
        {
            if (part.Length > MaximumOidLength || part.Split('.').Length < 2 || part.StartsWith('.') ||
                part.EndsWith('.') || part.Contains("..") || part.Any(c => c != '.' && (c < '0' || c > '9')))
                throw new InvalidDataException("Certificate algorithms must be numeric, dot-separated OIDs.");
            result.Add(part);
        }
        return result;
    }

    internal static HashSet<string> Names(string value)
    {
        var parts = Parts(value);
        if (parts.Any(part => part.Length > MaximumAlgorithmNameLength || part.Any(char.IsControl)))
            throw new InvalidDataException("Algorithm names allow 256 characters without control characters.");
        return new(parts, StringComparer.OrdinalIgnoreCase);
    }

    private static string[] Parts(string value)
    {
        if (value.Length > MaximumAlgorithmListLength)
            throw new InvalidDataException("Algorithm lists exceed 4096 characters.");
        var parts = value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > MaximumAlgorithmListEntries)
            throw new InvalidDataException("An algorithm list exceeds 128 entries.");
        return parts;
    }

    internal ApplicationEvidence ApplicationRules =>
        (RequireFullTdsEncryption ? ApplicationEvidence.Tds : 0) |
        (RequireEnhancedRdp ? ApplicationEvidence.Rdp : 0) |
        (RejectLegacyNtlm ? ApplicationEvidence.Ntlm : 0) |
        (RejectLegacyKerberos ? ApplicationEvidence.Kerberos : 0) |
        (RejectCleartextLogins ? ApplicationEvidence.Cleartext : 0);

    internal bool Applies(FlowEvidence flow)
    {
        bool Match(string pattern, string value) =>
            pattern == "*" || FileSystemName.MatchesSimpleExpression(pattern, value, ignoreCase: true);
        bool ProcessMatch(string name, string path) => Match(Process, name) || path.Length > 0 && Match(Process, path);
        var protocol = Protocol switch
        {
            PolicyProtocol.Tls => flow.Protocol is "TLS" or "DTLS",
            PolicyProtocol.Ssh => flow.Protocol == "SSH",
            PolicyProtocol.Smb => flow.Protocol == "SMB",
            PolicyProtocol.WireGuard => flow.Protocol == "WireGuard",
            PolicyProtocol.IkeV2 => flow.Protocol == "IKEv2",
            PolicyProtocol.Ldap => flow.Protocol == "LDAP",
            PolicyProtocol.Identity => flow.ServerIdentity != null,
            PolicyProtocol.Application => (flow.Application & ApplicationRules) != 0,
            _ => flow.Protocol == "OpenVPN"
        };
        return Enabled && protocol && Match(Computer, flow.Computer) &&
            Match(ServerName, flow.ServerName) && ProcessRole switch
            {
                PolicyEndpoint.Client => ProcessMatch(flow.ClientProcess, flow.ClientPath),
                PolicyEndpoint.Server => ProcessMatch(flow.ServerProcess, flow.ServerPath),
                _ => ProcessMatch(flow.ClientProcess, flow.ClientPath) ||
                    ProcessMatch(flow.ServerProcess, flow.ServerPath) ||
                    ProcessMatch(flow.EndpointProcess, flow.EndpointPath)
            };
    }

    private static string AttributeName(string name) => char.ToLowerInvariant(name[0]) + name[1..];
    private static readonly Dictionary<string, PropertyInfo> XmlProperties = typeof(CryptoPolicy).GetProperties()
        .Where(property => property.SetMethod?.IsPublic == true)
        .ToDictionary(property => AttributeName(property.Name));
    private static readonly Dictionary<string, PropertyInfo> TlsProperties =
        Properties.ToDictionary(property => AttributeName(property.Name));
    private static readonly Dictionary<string, PropertyInfo> ScopeProperties = XmlProperties
        .Where(item => item.Value.GetCustomAttribute<CategoryAttribute>()?.Category is "Identity" or "Scope")
        .ToDictionary();

    public XElement ToXml()
    {
        // Keep a single set inline. With alternatives, each child describes one complete set.
        var grouped = TlsAlternatives.Count > 0;
        var element = new XElement("policy", (grouped ? ScopeProperties : XmlProperties)
            .Select(item => new XAttribute(item.Key, item.Value.GetValue(this)!)));
        if (!grouped)
            return element;

        var defaults = new TlsRequirements();
        foreach (var set in TlsSets())
        {
            var child = new XElement("tls");
            foreach (var (name, property) in TlsProperties)
            {
                var value = property.GetValue(set)!;
                if (property.Name == nameof(MinimumTls) || !value.Equals(property.GetValue(defaults)))
                    child.Add(new XAttribute(name, value));
            }
            element.Add(child);
        }
        return element;
    }

    public static CryptoPolicy FromXml(XElement element)
    {
        static void Read(XElement source, TlsRequirements target, Dictionary<string, PropertyInfo> properties)
        {
            foreach (var attribute in source.Attributes())
            {
                var property = properties[attribute.Name.LocalName];
                var converter = TypeDescriptor.GetConverter(property.PropertyType);
                property.SetValue(target, converter.ConvertFromInvariantString(attribute.Value));
            }
        }

        var properties = element.HasElements ? ScopeProperties : XmlProperties;
        if (element.Name != "policy" || ConfigurationXml.HasUnexpectedContent(element, properties.Keys, "tls"))
            throw new InvalidDataException("A policy contains an unknown or misplaced setting.");
        var policy = new CryptoPolicy();
        Read(element, policy, properties);
        if (element.HasElements)
        {
            // A grouped policy shares scope only. Never apply an implicit fallback set.
            if (policy.Protocol != PolicyProtocol.Tls)
                throw new InvalidDataException("TLS requirement sets need a TLS policy.");
            foreach (var (index, child) in element.Elements("tls").Index())
            {
                if (child.Attribute("minimumTls") is null ||
                    ConfigurationXml.HasUnexpectedContent(child, TlsProperties.Keys))
                    throw new InvalidDataException("Each TLS set needs a version and only TLS requirements.");
                var set = new TlsRequirements();
                Read(child, set, TlsProperties);
                if (index == 0)
                    set.CopyTo(policy);
                else
                    policy.TlsAlternatives.Add(set);
            }
        }
        policy.Validate();
        return policy;
    }
}

public sealed class PolicyProtocolConverter : EnumConverter
{
    private static readonly string[] Names = ["TLS / DTLS", "SSH", "SMB", "WireGuard", "IKEv2", "OpenVPN", "LDAP",
        "Application", "Server Identity"];
    public PolicyProtocolConverter() : base(typeof(PolicyProtocol)) { }
    public override object? ConvertFrom(ITypeDescriptorContext? context, CultureInfo? culture, object value) =>
        value is string name && Array.IndexOf(Names, name) is >= 0 and var index ?
            (PolicyProtocol)index : base.ConvertFrom(context, culture, value);
    public override object? ConvertTo(ITypeDescriptorContext? context, CultureInfo? culture, object? value,
        Type destinationType) =>
        destinationType == typeof(string) && value is PolicyProtocol protocol && Enum.IsDefined(protocol) ?
            Names[(int)protocol] : base.ConvertTo(context, culture, value, destinationType);
}

public sealed class TlsVersionConverter : Int32Converter
{
    private static readonly string[] Names = ["SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"];
    private static readonly int[] Versions =
    [
        CryptoPolicy.Ssl30Version, CryptoPolicy.Tls10Version, CryptoPolicy.Tls11Version,
        CryptoPolicy.Tls12Version, CryptoPolicy.Tls13Version
    ];
    internal static string Name(int version) => Names[Array.IndexOf(Versions, version)];
    internal static int? FromName(string name) =>
        Array.IndexOf(Names, name) is >= 0 and var index ? Versions[index] : null;

    public override bool GetStandardValuesSupported(ITypeDescriptorContext? context) => true;
    public override bool GetStandardValuesExclusive(ITypeDescriptorContext? context) => true;
    public override StandardValuesCollection GetStandardValues(ITypeDescriptorContext? context) => new(Versions);
    public override object? ConvertFrom(ITypeDescriptorContext? context, CultureInfo? culture, object value) =>
        value is string name && FromName(name) is { } version ? version : base.ConvertFrom(context, culture, value);
    public override object? ConvertTo(ITypeDescriptorContext? context,
        CultureInfo? culture, object? value, Type destinationType) =>
        destinationType == typeof(string) && value is int version &&
            Array.IndexOf(Versions, version) is >= 0 and var index ?
            Names[index] : base.ConvertTo(context, culture, value, destinationType);
}

public sealed record PolicyIssue(string Status, string Message);
public sealed record PolicyResult(string Name, string Status, List<PolicyIssue> Issues)
{
    public const string Pass = "Pass";
    public const string Violation = "Violation";
    public const string Insufficient = "Insufficient evidence";
}

internal sealed class CompiledPolicy
{
    private sealed class TlsSet(TlsRequirements rule, int number)
    {
        public readonly TlsRequirements Rule = rule;
        public readonly string Label = $"Set {number} ({rule.VersionLabel()})";
        public readonly string VersionMismatch = rule.ExactTls ?
            $"Selected TLS version must be {rule.VersionLabel()}" : "TLS version below policy minimum";
        public readonly HashSet<int> AllowedCiphers = CryptoPolicy.Ids(rule.AllowedTlsCiphers);
        public readonly HashSet<int> ProhibitedCiphers = CryptoPolicy.Ids(rule.ProhibitedTlsCiphers);
        public readonly HashSet<int> Groups = CryptoPolicy.Ids(rule.AllowedGroups);
        public readonly HashSet<int> ServerSignatures = CryptoPolicy.Ids(rule.AllowedServerSignatures);
        public readonly HashSet<int> ClientSignatures = CryptoPolicy.Ids(rule.AllowedClientSignatures);
        public readonly HashSet<string> CertificateKeys = CryptoPolicy.Oids(rule.AllowedCertificateKeys);
        public readonly HashSet<string> CertificateSignatures = CryptoPolicy.Oids(rule.AllowedCertificateSignatures);

        public bool? MatchesVersion(FlowEvidence flow)
        {
            if (flow.Tls > 0)
                return Rule.ExactTls ? flow.Tls == Rule.MinimumTls : flow.Tls >= Rule.MinimumTls;

            // QUIC establishes a TLS 1.3 minimum, even when the exact wire version is unavailable.
            if (flow.Transport != "QUIC")
                return null;
            if (!Rule.ExactTls)
                return true;
            return Rule.MinimumTls < CryptoPolicy.Tls13Version ? false : null;
        }
    }

    public CryptoPolicy Policy { get; }
    private readonly TlsSet[] tlsSets;
    private readonly HashSet<string> expectedKeys;
    private readonly Dictionary<string, HashSet<string>> protocolNames;
    private readonly Dictionary<string, HashSet<int>> protocolIds;

    public CompiledPolicy(CryptoPolicy policy)
    {
        Policy = policy.Clone();
        Policy.Validate();
        tlsSets = Policy.Protocol == PolicyProtocol.Tls ?
            Policy.TlsSets().Select((set, index) => new TlsSet(set, index + 1)).ToArray() : [];
        expectedKeys = CryptoPolicy.Names(Policy.ExpectedServerKeys);
        protocolNames = Policy.NamedAlgorithmLists().Append(Policy.AllowedSshHostKeyFingerprints).Distinct()
            .ToDictionary(value => value, CryptoPolicy.Names);
        protocolIds = new[] { Policy.AllowedSmbCiphers, Policy.AllowedSmbSigningAlgorithms }.Distinct()
            .ToDictionary(value => value, CryptoPolicy.Ids);
    }

    public PolicyResult EvaluateApplicable(FlowEvidence flow)
    {
        var issues = new List<PolicyIssue>();
        if (flow.EvidenceError.Length > 0)
            issues.Add(new(PolicyResult.Insufficient, flow.EvidenceError));
        if (Policy.Protocol == PolicyProtocol.Identity && flow.ServerIdentity is { } identity)
        {
            // Approved keys support planned rotations and load-balanced services.
            if (expectedKeys.Count > 0)
                Require(issues, identity.Key.Length > 0, expectedKeys.Contains(identity.Key),
                    "Server key unavailable", "Server key outside the expected set");
            else if (identity.Status == "First seen" && Policy.FlagFirstKey)
                issues.Add(new(PolicyResult.Violation, "First server key observed in retained history"));
            else if (identity.Status == "Changed" && Policy.FlagKeyChanges)
                issues.Add(new(PolicyResult.Violation, "Server public key changed"));
            else if (identity.Status == "Unavailable" && (Policy.FlagFirstKey || Policy.FlagKeyChanges))
                issues.Add(new(PolicyResult.Insufficient, "Server key comparison unavailable"));
            if (identity.IssuerChanged && Policy.FlagIssuerChanges)
                issues.Add(new(PolicyResult.Violation, "Server certificate issuer changed"));
            if (Policy.ExpiryWarningDays > 0 && flow.Protocol is "TLS" or "DTLS")
            {
                var remaining = (decimal)identity.ExpiresUs - flow.FirstUs;
                Require(issues, identity.ExpiresUs != 0 && flow.FirstUs > 0,
                    remaining > Policy.ExpiryWarningDays * 86400L * DatabaseSource.MicrosecondsPerSecond,
                    "Certificate expiration unavailable", remaining <= 0 ? "Server certificate expired" :
                        $"Server certificate expires within {Policy.ExpiryWarningDays} days");
            }
            return Result(issues);
        }
        if (Policy.Protocol == PolicyProtocol.Application)
        {
            foreach (var finding in flow.ApplicationIssues)
                if ((finding.Kind & Policy.ApplicationRules) != 0)
                    issues.Add(finding.Issue);
            return Result(issues);
        }
        if (Policy.Protocol != PolicyProtocol.Tls)
            return EvaluateProtocol(flow, issues);

        // A connection must satisfy every requirement within one set.
        if (tlsSets.Length == 1)
        {
            EvaluateTls(flow, tlsSets[0], tlsSets[0].MatchesVersion(flow), issues);
            return Result(issues);
        }

        var rejected = new List<PolicyIssue>();
        var incomplete = new List<PolicyIssue>();
        var findings = new List<PolicyIssue>();
        foreach (var set in tlsSets)
        {
            var version = set.MatchesVersion(flow);
            if (version == false)
                continue;

            findings.Clear();
            EvaluateTls(flow, set, version, findings);
            if (findings.Count == 0)
                return Result(issues);

            // Report only missing evidence for sets that could still pass.
            var failed = findings.Any(issue => issue.Status == PolicyResult.Violation);
            foreach (var issue in findings)
                if (!failed || issue.Status == PolicyResult.Violation)
                    (failed ? rejected : incomplete).Add(new(issue.Status, $"{set.Label}: {issue.Message}"));
        }
        if (incomplete.Count > 0)
            issues.AddRange(incomplete);
        else if (rejected.Count > 0)
            issues.AddRange(rejected);
        else
            issues.Add(new(PolicyResult.Violation, "Selected TLS version is outside all requirement sets"));
        return Result(issues);
    }

    private static void EvaluateTls(FlowEvidence flow, TlsSet set, bool? version, List<PolicyIssue> issues)
    {
        var rule = set.Rule;
        Require(issues, version.HasValue, version == true, "Selected TLS version not observed", set.VersionMismatch);
        if (set.AllowedCiphers.Count > 0 || set.ProhibitedCiphers.Count > 0)
            Require(issues, flow.CipherId >= 0,
                (set.AllowedCiphers.Count == 0 || set.AllowedCiphers.Contains(flow.CipherId)) &&
                !set.ProhibitedCiphers.Contains(flow.CipherId), "Cipher suite selection not observed",
                "Selected TLS cipher suite is prohibited or outside the approved list");
        if (rule.MinimumTlsKeyBits > 0)
            Require(issues, flow.KeyBits >= 0, flow.KeyBits >= rule.MinimumTlsKeyBits,
                "Symmetric key size unavailable", "TLS symmetric key size is below the minimum");
        if (rule.RequireForwardSecrecy)
        {
            // Evaluate the observed selection independently of completion or endpoint trust.
            var exchange = flow.Exchange;
            bool? ephemeral = flow.Tls >= CryptoPolicy.Tls13Version || flow.Transport == "QUIC" ?
                flow.GroupId >= 0 && flow.KeyClass != "Unknown" ? true : exchange == "PSK only" ? false : null :
                exchange.StartsWith("ECDHE_", StringComparison.Ordinal) ||
                exchange.StartsWith("DHE_", StringComparison.Ordinal) ? true :
                exchange is "RSA" or "PSK" or "RSA_PSK" or "DH_RSA" or "DH_DSS" or "ECDH_RSA" or "ECDH_ECDSA" ?
                    false : null;
            Require(issues, ephemeral.HasValue, ephemeral == true, "Ephemeral key exchange not established",
                "Selected key exchange lacks forward secrecy");
        }
        if (rule.RequirePostQuantumKeyExchange)
            Require(issues, flow.KeyClass is not ("Unknown" or "Not observed" or "PSK only"),
                flow.KeyClass.Contains("post-quantum",
                StringComparison.OrdinalIgnoreCase), "Key-establishment classification unavailable",
                "Classical key establishment selected");
        if (rule.RequireStandardizedPqGroup && flow.KeyClass.Contains("post-quantum",
            StringComparison.OrdinalIgnoreCase))
            Require(issues, flow.GroupStatus.Length > 0 && flow.GroupStatus != "Unknown",
                flow.GroupStatus == "Standardized", "PQ group standardization status unavailable",
                "PQ group is not standardized");
        if (set.Groups.Count > 0)
            Require(issues, flow.GroupId >= 0, set.Groups.Contains(flow.GroupId), "Selected group ID not observed",
                "Selected group is outside the approved list");
        foreach (var (required, status, observed, approved, label) in new[]
        {
            (rule.RequirePostQuantumServerAuthentication, flow.ServerAuth, flow.ServerSignatureIds,
                set.ServerSignatures, "Server"),
            (rule.RequirePostQuantumClientAuthentication, flow.ClientAuth, flow.ClientSignatureIds,
                set.ClientSignatures, "Client")
        })
        {
            if (required)
                Require(issues, status is not ("Unknown" or "Not observed" or "PSK selected"), status == "Post-quantum",
                    label + " authentication classification unavailable", label + " authentication is not fully PQ");
            if (approved.Count > 0)
                Require(issues, observed.Count > 0, observed.All(approved.Contains),
                    label + " signature scheme not observed", label + " signature scheme is outside the approved list");
        }
        var certificates = flow.Certificates.Where(certificate =>
            rule.CertificateRole == PolicyCertificateRole.Both ||
            certificate.Role == (rule.CertificateRole == PolicyCertificateRole.Server ?
                "server" : "client")).ToList();
        var certificateRule = rule.RequireCertificateEvidence || rule.RequirePostQuantumCertificateSignatures ||
            set.CertificateKeys.Count > 0 || set.CertificateSignatures.Count > 0;
        if (certificateRule)
        {
            foreach (var role in rule.CertificateRole switch
            {
                PolicyCertificateRole.Both => new[] { "server", "client" },
                PolicyCertificateRole.Client => new[] { "client" },
                _ => new[] { "server" }
            })
                Require(issues, certificates.Any(certificate => certificate.Role == role), true,
                    role + " presented certificate evidence unavailable", "");
        }
        foreach (var certificate in certificates)
        {
            if (rule.RequirePostQuantumCertificateSignatures)
                Require(issues, certificate.SignatureClass is not ("" or "Unknown"),
                    certificate.SignatureClass == "Post-quantum",
                    "Certificate signature classification unavailable",
                        "Presented chain contains a classical signature");
            if (set.CertificateKeys.Count > 0)
                Require(issues, certificate.KeyOid.Length > 0, set.CertificateKeys.Contains(certificate.KeyOid),
                    "Certificate public-key OID unavailable",
                    "Certificate public-key algorithm is outside the approved list");
            if (set.CertificateSignatures.Count > 0)
                Require(issues, certificate.SignatureOid.Length > 0,
                    set.CertificateSignatures.Contains(certificate.SignatureOid),
                    "Certificate signature OID unavailable",
                    "Certificate signature algorithm is outside the approved list");
        }
        if (rule.RequireEndpointCompletion)
            Require(issues, flow.Completion != "Not confirmed", flow.Completion == "Completed",
                "Endpoint handshake completion not reported", "Endpoint reported failure or conflicting outcomes");
        if (rule.RequirePeerVerification)
            Require(issues, flow.PeerVerification != "Not reported", flow.PeerVerification == "Verified",
                "Endpoint peer verification not reported",
                "Endpoint reported unverified or conflicting peer verification");
    }

    private PolicyResult EvaluateProtocol(FlowEvidence flow, List<PolicyIssue> issues)
    {
        var evidence = flow.ProtocolEvidence;

        // Unsupported types and unreadable strings leave selected protocol evidence unknown.
        JsonElement Value(params string[] path)
        {
            var value = evidence;
            foreach (var name in path)
                if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty(name, out value))
                    return default;
            return value;
        }
        string String(JsonElement value)
        {
            if (value.ValueKind != JsonValueKind.String)
                return "";
            try { return value.GetString() ?? ""; }
            catch (InvalidOperationException) { return ""; }
        }
        string Text(params string[] path) => String(Value(path));
        int Integer(JsonElement value)
        {
            if (value.ValueKind == JsonValueKind.Number)
                return value.TryGetInt32(out var number) ? number : -1;
            return CryptoPolicy.AlgorithmId(String(value));
        }
        int Number(params string[] path) => Integer(Value(path));
        void Approved(string list, string selected, string label)
        {
            var names = protocolNames[list];
            if (names.Count > 0)
                Require(issues, selected.Length > 0 && selected != "Not selected", names.Contains(selected),
                    label + " selection not observed", label + " is outside the approved list");
        }
        void ApprovedIds(string list, string name, string label)
        {
            var allowed = protocolIds[list];
            if (allowed.Count == 0)
                return;
            var value = Value(name);
            var observed = value.ValueKind == JsonValueKind.Array && value.GetArrayLength() > 0;
            var approved = true;

            // Missing entries cannot hide a violation established by another selected algorithm.
            if (value.ValueKind == JsonValueKind.Array)
                foreach (var item in value.EnumerateArray())
                {
                    var selected = Integer(item);
                    if (selected is < 0 or > ushort.MaxValue)
                        observed = false;
                    else
                        approved &= allowed.Contains(selected);
                }
            Require(issues, observed, true, label + " not observed", "");
            Require(issues, true, approved, "", label + " is outside the approved list");
        }

        // Assess SSH selections and public keys independently of user authentication or host trust.
        if (Policy.Protocol == PolicyProtocol.Ssh)
        {
            Approved(Policy.AllowedSshKeyExchanges, Text("ssh_selection", "key_exchange"), "SSH key exchange");
            Approved(Policy.AllowedSshHostKeys, Text("ssh_selection", "host_key"), "SSH host-key algorithm");
            foreach (var direction in new[] { "c2s", "s2c" })
            {
                var cipher = Text("ssh_selection", "cipher_" + direction);
                Approved(Policy.AllowedSshCiphers, cipher, "SSH " + direction + " cipher");
                var mac = cipher.Contains("gcm@openssh.com", StringComparison.Ordinal) ||
                    cipher == "chacha20-poly1305@openssh.com" ? "implicit-aead" :
                    Text("ssh_selection", "mac_" + direction);
                Approved(Policy.AllowedSshMacs, mac, "SSH " + direction + " MAC");
            }
            if (Policy.MinimumSshHostKeyBits > 0)
            {
                var bits = Number("ssh_host_key_bits");
                Require(issues, bits > 0, bits >= Policy.MinimumSshHostKeyBits,
                    "SSH host-key size not observed", "SSH host key is below the minimum size");
            }
            Approved(Policy.AllowedSshHostKeyFingerprints, Text("ssh_host_key_sha256"), "SSH host-key fingerprint");
        }

        // Negotiated requirements, observed signing, and observed encryption are distinct SMB evidence.
        else if (Policy.Protocol == PolicyProtocol.Smb)
        {
            if (Policy.MinimumSmbDialect > 0)
            {
                // A selected SMB1 reply predates every SMB2 minimum; a rejected dialect list selects nothing.
                var legacy = Number("smb_selected_dialect") <= 0 && Text("smb_legacy_response_format").Length > 0;
                Require(issues, Number("smb_selected_dialect") > 0 || legacy,
                    Number("smb_selected_dialect") >= Policy.MinimumSmbDialect,
                    "SMB dialect selection not observed", "SMB dialect is below the minimum");
            }
            if (Policy.RequireSmbSigningRequired)
            {
                var signing = Value("smb_server_signing_required").ValueKind;
                Require(issues, signing is JsonValueKind.True or JsonValueKind.False, signing == JsonValueKind.True,
                    "SMB server signing requirement not observed", "SMB server does not require signing");
            }
            if (Policy.RequireSmbSigning)
                Require(issues, Value("smb_signed_message_observed").ValueKind == JsonValueKind.True, true,
                    "Signed SMB framing not observed; negotiation alone is insufficient", "");
            if (Policy.RequireSmbEncryption)
                Require(issues, Value("smb_encrypted_transform_observed").ValueKind == JsonValueKind.True, true,
                    "Encrypted SMB framing not observed; capabilities alone are insufficient", "");
            ApprovedIds(Policy.AllowedSmbCiphers, "smb_selected_cipher", "SMB encryption algorithm");
            ApprovedIds(Policy.AllowedSmbSigningAlgorithms, "smb_selected_signing_algorithm", "SMB signing algorithm");
        }

        else if (Policy.Protocol == PolicyProtocol.Ldap)
        {
            if (Policy.RequireLdapSaslProtection)
            {
                var protection = Text("ldap_session_protection");
                Require(issues, protection is "None" or "Signed" or "Sealed", protection is "Signed" or "Sealed",
                    "LDAP session protection not established", "LDAP session is not protected by SASL");
            }
        }

        // VPN algorithm evidence does not imply authentication or an established tunnel.
        else
        {
            Approved(Policy.AllowedVpnCiphers, Policy.Protocol == PolicyProtocol.OpenVpn ?
                Text("vpn_data_cipher") : Text("encryption"), "VPN encryption algorithm");
            Approved(Policy.AllowedVpnKeyExchanges, Policy.Protocol == PolicyProtocol.OpenVpn ?
                Text("vpn_data_key_exchange") : Text("key_exchange"), "VPN key exchange");
            if (Policy.MinimumVpnKeyBits > 0)
            {
                var bits = Number(Policy.Protocol == PolicyProtocol.OpenVpn ?
                    "vpn_data_key_bits" : "symmetric_key_bits");
                Require(issues, bits > 0, bits >= Policy.MinimumVpnKeyBits,
                    "VPN symmetric key size not observed", "VPN key size is below the minimum");
            }
            if (Policy.RequireVpnAuthentication)
            {
                var authentication = Text("vpn_authentication");
                Require(issues, authentication is "Verified" or "Failed", authentication == "Verified",
                    "VPN authentication requires endpoint evidence", "VPN authentication failed");
            }
            if (Policy.Protocol == PolicyProtocol.OpenVpn)
            {
                var version = TlsVersionConverter.FromName(Text("openvpn_tls_version"));
                Require(issues, version.HasValue, version >= Policy.MinimumOpenVpnTls,
                    "OpenVPN control TLS selection not observed", "OpenVPN control TLS is below the minimum");
                Approved(Policy.AllowedOpenVpnControlCiphers, Text("openvpn_tls", "selected_cipher"),
                    "OpenVPN control TLS cipher");
            }
        }
        return Result(issues);
    }

    private static void Require(List<PolicyIssue> issues, bool observed, bool accepted,
        string missing, string violation)
    {
        if (!observed)
            issues.Add(new(PolicyResult.Insufficient, missing));
        else if (!accepted)
            issues.Add(new(PolicyResult.Violation, violation));
    }

    private PolicyResult Result(List<PolicyIssue> issues)
    {
        issues = issues.Distinct().ToList();
        return new(Policy.Name, issues.Any(issue => issue.Status == PolicyResult.Violation) ?
            PolicyResult.Violation :
            issues.Count > 0 ? PolicyResult.Insufficient : PolicyResult.Pass, issues);
    }
}

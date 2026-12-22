#include "Crypto.h"
#include "Protocols.h"
#include "Vpn.h"
#include <windows.h>
#include <wincrypt.h>
#include <algorithm>
#include <bit>
#include <cstdio>
#include <stdexcept>

namespace Cipherazzi
{
#include "TlsRegistry.inc"

namespace CryptoDetail
{
template<size_t Size>
std::string_view registeredName(const std::pair<uint32_t, std::string_view> (&values)[Size], uint16_t id)
{
    const auto found = std::lower_bound(std::begin(values), std::end(values), id,
        [](const auto& entry, uint16_t value) { return entry.first < value; });
    return found != std::end(values) && found->first == id ? found->second : std::string_view{};
}

template<size_t Size>
std::string registryName(const std::pair<uint32_t, std::string_view> (&values)[Size], uint16_t id)
{
    const auto name = registeredName(values, id);
    return name.empty() ? hex16(id) : std::string(name);
}

template<size_t Size>
void appendRegistryName(std::string& output, const std::pair<uint32_t, std::string_view> (&values)[Size],
    uint16_t id)
{
    if (const auto name = registeredName(values, id); !name.empty())
        output += name;
    else
        output += hex16(id);
}
}
using namespace CryptoDetail;

// SSL 2.0 cipher kinds are three bytes; each names its cipher, key length, and hash, and all use RSA key transport.
struct LegacyCipher
{
    uint32_t id;
    const char* name;
    const char* encryption;
    int keyBits;
};
constexpr LegacyCipher LegacyCiphers[]
{
    {0x010080, "SSL_CK_RC4_128_WITH_MD5", "RC4_128", 128},
    {0x020080, "SSL_CK_RC4_128_EXPORT40_WITH_MD5", "RC4_40", 40},
    {0x030080, "SSL_CK_RC2_128_CBC_WITH_MD5", "RC2_CBC_128", 128},
    {0x040080, "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5", "RC2_CBC_40", 40},
    {0x050080, "SSL_CK_IDEA_128_CBC_WITH_MD5", "IDEA_CBC", 128},
    {0x060040, "SSL_CK_DES_64_CBC_WITH_MD5", "DES_CBC", 56},
    {0x0700c0, "SSL_CK_DES_192_EDE3_CBC_WITH_MD5", "3DES_EDE", 168}
};

std::string cipherName(uint32_t id)
{
    if (id <= 0xffff)
        return registryName(CipherNames, static_cast<uint16_t>(id));
    const auto found = std::ranges::find(LegacyCiphers, id, &LegacyCipher::id);
    return found == std::end(LegacyCiphers) ? hex24(id) : found->name;
}

int cipherId(std::string_view name)
{
    const auto found = std::ranges::find_if(CipherNames, [&](const auto& entry) { return name == entry.second; });
    return found == std::end(CipherNames) ? -1 : static_cast<int>(found->first);
}
std::string groupName(uint16_t id) { return registryName(GroupNames, id); }
std::string signatureName(uint16_t id) { return registryName(SignatureNames, id); }
void appendGroupName(std::string& output, uint16_t id) { appendRegistryName(output, GroupNames, id); }
void appendSignatureName(std::string& output, uint16_t id) { appendRegistryName(output, SignatureNames, id); }

size_t NegotiationStage::memory() const
{
    size_t bytes = sni.capacity() + alpn.capacity() + keyShares.capacity() * sizeof(KeyShare) +
        ciphers.capacity() * sizeof(uint32_t);
    for (const auto* values : {&versions, &groups, &signatures, &certificateSignatures, &extensions})
        bytes += values->capacity() * sizeof(uint16_t);
    return bytes;
}

size_t Observation::Crypto::memory() const
{
    size_t bytes = clientSession.capacity() + serverSession.capacity() + stages.capacity() * sizeof(NegotiationStage) +
        srtpProfiles.capacity() * sizeof(uint16_t);
    for (const auto& stage : stages)
        bytes += stage.memory();
    for (const auto* value : {&offeredGroups, &offeredSignatures, &offeredCertificateSignatures, &offeredKeyShares,
        &clientExtensions, &serverExtensions, &offeredPskModes, &group, &signature, &clientSignature,
        &downgrade, &serverCiphers, &alertSide, &ssl2ErrorSide})
        bytes += value->capacity();
    for (const auto* chain : {&serverCertificates, &clientCertificates})
        for (const auto& certificate : *chain)
            bytes += certificate->capacity() + sizeof(certificate);
    return bytes;
}

size_t Observation::memory() const
{
    size_t bytes = sizeof(*this) + crypto.memory() + (ssh ? sizeof(Ssh) + ssh->memory() : 0) +
        (vpn ? sizeof(ProtocolEvidence) + vpn->retainedBytes : 0) +
        (application ? sizeof(ProtocolEvidence) + application->retainedBytes : 0) +
        sourceOwner.memory() + destinationOwner.memory() - 2 * sizeof(Owner);
    for (const auto* value : {&sni, &offeredVersions, &offeredCiphers, &offeredAlpn, &selectedAlpn, &state, &detail,
        &closeReason, &quicOriginalId, &quicClientId, &quicServerId, &quicRetryId})
        bytes += value->capacity();
    return bytes + quicPaths.capacity() * sizeof(QuicPath);
}

std::string sha256(Bytes bytes)
{
    std::array<BYTE, 32> digest{};
    DWORD size = static_cast<DWORD>(digest.size());
    if (!CryptHashCertificate2(L"SHA256", 0, nullptr, bytes.data(), static_cast<DWORD>(bytes.size()),
        digest.data(), &size))
        throw std::runtime_error("Could not compute SHA-256");
    return hex(digest);
}

std::string alertName(int code)
{
    switch (code)
    {
    case 0: return "close_notify";
    case 10: return "unexpected_message";
    case 20: return "bad_record_mac";
    case 21: return "decryption_failed";
    case 22: return "record_overflow";
    case 40: return "handshake_failure";
    case 42: return "bad_certificate";
    case 43: return "unsupported_certificate";
    case 44: return "certificate_revoked";
    case 45: return "certificate_expired";
    case 46: return "certificate_unknown";
    case 47: return "illegal_parameter";
    case 48: return "unknown_ca";
    case 49: return "access_denied";
    case 50: return "decode_error";
    case 51: return "decrypt_error";
    case 70: return "protocol_version";
    case 71: return "insufficient_security";
    case 80: return "internal_error";
    case 86: return "inappropriate_fallback";
    case 90: return "user_canceled";
    case 109: return "missing_extension";
    case 110: return "unsupported_extension";
    case 112: return "unrecognized_name";
    case 115: return "unknown_psk_identity";
    case 116: return "certificate_required";
    case 120: return "no_application_protocol";
    default: return code < 0 ? "" : std::to_string(code);
    }
}

std::string ssl2ErrorName(int code)
{
    switch (code)
    {
    case 1: return "NO_CIPHER_ERROR";
    case 2: return "NO_CERTIFICATE_ERROR";
    case 4: return "BAD_CERTIFICATE_ERROR";
    case 6: return "UNSUPPORTED_CERTIFICATE_TYPE_ERROR";
    default: return code < 0 ? "" : std::to_string(code);
    }
}

std::string signatureClass(int id)
{
    if (id < 0)
        return "Not reported";
    if ((id >= 0x0904 && id <= 0x0906) || (id >= 0x0911 && id <= 0x091c))
        return "Post-quantum";
    return signatureName(static_cast<uint16_t>(id)) != hex16(static_cast<uint16_t>(id)) ? "Classical" : "Unknown";
}

namespace CryptoDetail
{
std::pair<std::string, std::string> certificateAlgorithm(std::string_view oid)
{
    static constexpr const char* names[]
    {
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"
    };
    for (int i = 0; i < std::size(names); ++i)
        if (oid == "2.16.840.1.101.3.4.3." + std::to_string(17 + i))
            return {names[i], "Post-quantum"};
    for (const auto* classical : {"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.10",
        "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", "1.2.840.10045.2.1",
        "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4", "1.3.101.112", "1.3.101.113",
        "1.2.840.10040.4.1", "2.16.840.1.101.3.4.3.2"})
        if (oid == classical)
            return {"", "Classical"};
    return {"", "Unknown"};
}
}
using namespace CryptoDetail;

size_t EndpointReport::memory() const
{
    size_t bytes = sizeof(*this) + alpn.capacity() + quicId.capacity() + algorithm.capacity() + mode.capacity() +
        peerName.capacity() + owner.memory() - sizeof(Owner);
    for (const auto* chain : {&serverCertificates, &clientCertificates})
    {
        bytes += chain->capacity() * sizeof(std::shared_ptr<const std::vector<uint8_t>>);
        for (const auto& certificate : *chain)
            bytes += certificate->capacity();
    }
    return bytes;
}

Json certificateMetadata(Bytes bytes)
{
    // Decode public metadata without fetching chains, contacting revocation servers, or trusting the certificate.
    using Certificate = std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)>;
    Certificate certificate(CertCreateCertificateContext(X509_ASN_ENCODING, bytes.data(),
        static_cast<DWORD>(bytes.size())), CertFreeCertificateContext);
    if (!certificate)
        return {{"decode_status", "Invalid or unsupported X.509 certificate"}};
    const auto& info = *certificate->pCertInfo;
    auto name = [](CERT_NAME_BLOB blob)
    {
        const auto size = CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR, nullptr, 0);
        std::wstring result(size, L'\0');
        if (size)
            CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR, result.data(), size);
        if (!result.empty())
            result.pop_back();
        return utf8(result);
    };
    auto oid = [](const char* identifier)
    {
        // An identifier Windows does not know is otherwise looked up in Active Directory.
        const auto* found = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, const_cast<char*>(identifier),
            CRYPT_OID_DISABLE_SEARCH_DS_FLAG);
        return found && found->pwszName ? utf8(found->pwszName) : std::string(identifier);
    };
    std::string serial;
    for (size_t index = info.SerialNumber.cbData; index > 0; --index)
    {
        char value[3]{};
        sprintf_s(value, "%02X", info.SerialNumber.pbData[index - 1]);
        serial += value;
    }
    Json result{
        {"decode_status", "Decoded"}, {"subject", name(info.Subject)}, {"issuer", name(info.Issuer)},
        {"serial", serial}, {"signature_algorithm", oid(info.SignatureAlgorithm.pszObjId)},
        {"signature_oid", info.SignatureAlgorithm.pszObjId},
        {"public_key_type", oid(info.SubjectPublicKeyInfo.Algorithm.pszObjId)},
        {"public_key_oid", info.SubjectPublicKeyInfo.Algorithm.pszObjId},
        {"not_before_us", filetimeUs(info.NotBefore)}, {"not_after_us", filetimeUs(info.NotAfter)},
        {"trust", "Not evaluated; certificate presentation only"}, {"dns_names", Json::array()}
    };
    const auto keyAlgorithm = certificateAlgorithm(info.SubjectPublicKeyInfo.Algorithm.pszObjId);
    const auto signatureAlgorithm = certificateAlgorithm(info.SignatureAlgorithm.pszObjId);
    result["public_key_class"] = keyAlgorithm.second;
    result["certificate_signature_class"] = signatureAlgorithm.second;
    if (!keyAlgorithm.first.empty())
        result["public_key_type"] = keyAlgorithm.first;
    if (!signatureAlgorithm.first.empty())
        result["signature_algorithm"] = signatureAlgorithm.first;
    const auto bits = CertGetPublicKeyLength(X509_ASN_ENCODING,
        const_cast<PCERT_PUBLIC_KEY_INFO>(&info.SubjectPublicKeyInfo));
    result["public_key_bits"] = bits ? Json(bits) : Json(nullptr);
    BYTE* raw = nullptr;
    DWORD size = 0;
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, &info.SubjectPublicKeyInfo,
        CRYPT_ENCODE_ALLOC_FLAG, nullptr, &raw, &size))
    {
        std::unique_ptr<void, decltype(&LocalFree)> encoded(raw, LocalFree);
        result["spki_sha256"] = sha256(Bytes(raw, size));
    }
    const auto* extension = CertFindExtension(szOID_SUBJECT_ALT_NAME2, info.cExtension, info.rgExtension);
    CERT_ALT_NAME_INFO* names = nullptr;
    if (extension && CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, extension->Value.pbData,
        extension->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, nullptr, &names, &size))
    {
        std::unique_ptr<void, decltype(&LocalFree)> decoded(names, LocalFree);
        for (DWORD index = 0; index < names->cAltEntry && index < 256; ++index)
        {
            const auto& entry = names->rgAltEntry[index];
            if (entry.dwAltNameChoice == CERT_ALT_NAME_DNS_NAME && entry.pwszDNSName)
                result["dns_names"].push_back(utf8(entry.pwszDNSName));
        }
    }
    return result;
}

namespace CryptoDetail
{
// Builds the indexed columns from a lookup that returns a member's serialized JSON value.
template<class Member>
IndexedEvidence indexEvidence(const Member& member)
{
    auto text = [&](std::string_view key) -> std::optional<std::string>
    {
        const auto found = member(key);
        if (!found || *found == "null")
            return std::nullopt;
        const std::string_view value = *found;
        if (value == "true" || value == "false")
            return value == "true" ? "1" : "0";
        if (value.front() != '"')
            return std::string(value);
        return !value.contains('\\') ? std::string(value.substr(1, value.size() - 2)) :
            Json::parse(value).string();
    };
    IndexedEvidence result;
    result.transport = text("transport").value_or("TCP");
    result.groupClass = text("group_class");
    result.confirmation = text("handshake_confirmation");
    result.httpHost = text("http_host");
    result.httpHosts = member("http_hosts").has_value();
    result.profile = "[";
    for (const auto field : ProfileFields)
    {
        const auto value = member(field);
        if (result.profile.size() > 1)
            result.profile += ',';
        result.profile += value ? std::string_view(*value) : "null";
    }
    result.profile += ']';
    return result;
}
}

IndexedEvidence indexEvidence(const Json& document)
{
    return CryptoDetail::indexEvidence([&document](std::string_view key) -> std::optional<std::string>
    {
        const auto* found = document.find(key);
        return found ? std::optional(found->dump(true)) : std::nullopt;
    });
}

IndexedEvidence indexEvidence(const JsonObjectWriter& document)
{
    return CryptoDetail::indexEvidence([&document](std::string_view key) { return document.member(key); });
}

namespace CryptoDetail
{
void addNegotiationEvidence(JsonObjectWriter& data, const Observation::Crypto& crypto)
{
    // Classify assigned numeric identifiers; unknown values never inherit a class from their display names.
    struct PqGroup
    {
        uint16_t id;
        const char* first;
        const char* second;
        const char* standardization;
        const char* reference;
    };
    static constexpr PqGroup groups[]
    {
        {0x0200, "ML-KEM-512", "", "Draft", "draft-ietf-tls-mlkem-10"},
        {0x0201, "ML-KEM-768", "", "Draft", "draft-ietf-tls-mlkem-10"},
        {0x0202, "ML-KEM-1024", "", "Draft", "draft-ietf-tls-mlkem-10"},
        {0x11e9, "secp256r1", "ML-KEM-512", "Draft", "draft-rosomakho-tls-ecdhe-mlkem512-00"},
        {0x11ea, "ML-KEM-512", "X25519", "Draft", "draft-rosomakho-tls-ecdhe-mlkem512-00"},
        {0x11eb, "secp256r1", "ML-KEM-768", "Standardized", "RFC 10024"},
        {0x11ec, "ML-KEM-768", "X25519", "Standardized", "RFC 10024"},
        {0x11ed, "secp384r1", "ML-KEM-1024", "Standardized", "RFC 10024"},
        {0x11ee, "SM2", "ML-KEM-768", "Draft", "draft-yang-tls-hybrid-sm2-mlkem-03"},
        {0x6399, "X25519", "Kyber768Draft00", "Obsolete", "RFC 10024"},
        {0x639a, "secp256r1", "Kyber768Draft00", "Obsolete", "RFC 10024"}
    };
    data.value("classification_rule_version", 1);
    std::string_view groupClass = crypto.groupId < 0 ? "Not observed" : "Unknown";
    std::string_view standardization = groupClass, reference;
    std::string_view components[2];
    size_t componentCount = 0;
    std::string component;
    const auto id = crypto.groupId;
    const auto found = std::ranges::find(groups, id, &PqGroup::id);
    if (found != std::end(groups))
    {
        groupClass = *found->second ? "Hybrid post-quantum" : "Post-quantum";
        standardization = found->standardization;
        reference = found->reference;
        components[componentCount++] = found->first;
        if (*found->second)
            components[componentCount++] = found->second;
    }
    else if ((id >= 1 && id <= 41) || (id >= 256 && id <= 260) || id == 65281 || id == 65282)
    {
        groupClass = "Classical";
        standardization = id <= 8 || (id >= 15 && id <= 21) ? "Deprecated" : "Assigned";
        reference = "IANA TLS Supported Groups";
        component = groupName(static_cast<uint16_t>(id));
        components[componentCount++] = component;
    }
    else if (id >= 0 && (id & 0x0f0f) == 0x0a0a && (id >> 8) == (id & 0xff))
    {
        standardization = "GREASE";
        reference = "RFC 8701";
    }
    else if ((id >= 508 && id <= 511) || (id >= 65024 && id <= 65279))
        standardization = "Private use";
    else if (id < 0 && crypto.dhBits >= 0)
    {
        groupClass = "Classical";
        standardization = "Not applicable";
        components[componentCount++] = "Finite-field Diffie-Hellman";
    }
    data.array("group_components", std::span(components, componentCount));
    data.text("group_reference", reference);
    data.text("group_class", groupClass);
    data.text("group_standardization", standardization);

    // Persist bounded, ordered metadata without retaining key-share contents or session secrets.
    std::string stages = "[";
    size_t ordinal = 0;
    for (const auto& stage : crypto.stages)
    {
        auto numeric = [](int value) { return value < 0 ? Json(nullptr) : Json(value); };
        JsonObjectWriter entry(18, 512, true);
        entry.text("type", stage.type == NegotiationStage::Type::ClientHello ? "ClientHello" :
            stage.type == NegotiationStage::Type::HelloRetryRequest ? "HelloRetryRequest" : "ServerHello");
        entry.value("ordinal", ++ordinal);
        entry.value("timestamp_us", stage.timestampUs);
        entry.value("handshake_bytes", stage.handshakeBytes);
        entry.value("legacy_version", stage.legacyVersion);
        entry.value("selected_version", numeric(stage.selectedVersion));
        entry.value("cipher_id", numeric(stage.cipherId));
        entry.value("selected_group_id", numeric(stage.selectedGroupId));
        entry.value("ech_offered", stage.ech);
        entry.text("sni", stage.sni);
        entry.text("alpn", stage.alpn);
        entry.array("offered_version_ids", stage.versions);
        entry.array("cipher_ids", stage.ciphers);
        entry.array("group_ids", stage.groups);
        entry.array("signature_ids", stage.signatures);
        entry.array("certificate_signature_ids", stage.certificateSignatures);
        entry.array("extension_ids", stage.extensions);

        // Each share is a fixed two-member object, written in the same key order as the others.
        std::string shares = "[";
        for (const auto& share : stage.keyShares)
        {
            char digits[8];
            shares += shares.size() > 1 ? ",{\"bytes\":" : "{\"bytes\":";
            shares.append(digits, std::to_chars(digits, digits + sizeof(digits), share.bytes).ptr);
            shares += ",\"group_id\":";
            shares.append(digits, std::to_chars(digits, digits + sizeof(digits), share.group).ptr);
            shares += '}';
        }
        shares += ']';
        entry.raw("key_shares", shares);
        if (stages.size() > 1)
            stages += ',';
        stages += entry.dump();
    }
    stages += ']';
    data.raw("negotiation_stages", stages);
    data.value("negotiation_stages_dropped", crypto.stagesDropped);
    data.value("negotiation_history_truncated", crypto.stagesDropped != 0);
}
}
using namespace CryptoDetail;

void CryptoCatalog::forget(const std::string& hash)
{
    const auto found = certificates_.find(hash);
    if (found == certificates_.end())
        return;
    certificateBytes_ -= found->second.size();
    certificates_.erase(found);
    std::erase(order_, hash);
}

CryptoSummary CryptoCatalog::summarize(const Observation& observation, const CertificateSink& sink)
{
    if (observation.protocol != Observation::Protocol::Tls)
        return summarizeProtocol(observation);
    const auto& c = observation.crypto;
    const bool tls13 = observation.serverHello && observation.version >= Tls13Version;
    CryptoSummary summary;
    summary.group = c.group;
    auto numeric = [](int64_t value) { return value < 0 ? Json(nullptr) : Json(value); };
    auto presentTime = [](int64_t value) { return value ? Json(value) : Json(nullptr); };

    // Serialize directly in key order; building and then dumping a value tree dominated summary cost.
    JsonObjectWriter data(128, 4096, true);
    data.text("protocol", observation.dtlsVersion ? "DTLS" : "TLS");
    data.text("transport", observation.quic ? "QUIC" : observation.udp ? "UDP" : "TCP");
    data.value("loopback", observation.loopback);
    data.value("ownership_until_us", observation.ownershipUntilUs);
    data.text("evidence_source", "Packet");
    data.text("handshake_confirmation", "Not confirmed by endpoint");
    data.text("client_hello_visibility", observation.echOffered ? "Outer ClientHello; inner offers unavailable" :
        c.legacyHello ? "SSL 2.0-format ClientHello; it cannot carry extensions" : "Visible ClientHello");
    data.text("offered_groups", c.offeredGroups);
    data.text("offered_key_shares", c.offeredKeyShares);
    data.text("offered_signatures", c.offeredSignatures);
    data.text("offered_certificate_signatures", c.offeredCertificateSignatures);
    data.text("client_extensions", c.clientExtensions);
    data.text("server_extensions", c.serverExtensions);
    data.value("selected_group_id", numeric(c.groupId));
    data.text("selected_group", c.group);
    data.value("dh_parameter_bits", numeric(c.dhBits));
    data.text("handshake_signature", c.signature);
    data.text("client_handshake_signature", c.clientSignature);
    data.text("offered_psk_modes", c.offeredPskModes);
    data.value("psk_offers", numeric(c.pskOffers));
    data.value("selected_psk_index", numeric(c.selectedPsk));
    data.value("early_data_offered", numeric(c.earlyDataOffered));
    data.text("early_data_accepted", c.earlyDataOffered == 0 ? "Not applicable" :
        c.earlyDataAccepted.has_value() ? (*c.earlyDataAccepted ? "Accepted" : "Rejected") :
        tls13 ? "Encrypted; unknown" : !observation.serverHello && c.earlyDataOffered == 1 ?
        "Not observed" : "Not applicable");
    data.value("ems_offered", numeric(c.emsOffered));
    data.value("ems_selected", numeric(c.emsSelected));
    data.value("secure_renegotiation", numeric(c.secureRenegotiation));
    data.value("session_ticket_offered", numeric(c.ticketOffered));
    data.value("compression_method", numeric(c.compression));
    data.text("downgrade_marker", c.downgrade);
    data.value("certificate_requested", numeric(c.certificateRequested));
    data.value("client_certificate_presented", numeric(c.clientCertificatePresented));
    data.value("alert_code", numeric(c.alertCode));
    data.value("alert_level", numeric(c.alertLevel));
    data.text("alert_name", alertName(c.alertCode));
    data.text("alert_sender", c.alertSide);
    data.value("alert_us", presentTime(c.alertUs));
    data.value("client_hello_us", presentTime(c.clientHelloUs));
    data.value("server_hello_us", presentTime(c.serverHelloUs));
    data.value("retry_us", presentTime(c.retryUs));
    data.text("retry_group", c.retryGroupId < 0 ? "" : groupName(static_cast<uint16_t>(c.retryGroupId)));

    // A visible ALPN offer does not establish selection. Port-only evidence is explicitly tentative.
    const auto dns = observation.quic ? "doq" : "dot";
    bool dnsOffered = false, mqttOffered = false, amqpOffered = false;
    std::string_view offers = observation.offeredAlpn;
    while (!offers.empty())
    {
        const auto comma = offers.find(", ");
        const auto protocol = offers.substr(0, comma);
        dnsOffered |= protocol == dns;
        mqttOffered |= protocol == "mqtt";
        amqpOffered |= protocol == "amqp";
        if (comma == offers.npos)
            break;
        offers.remove_prefix(comma + 2);
    }
    if (!observation.dtlsVersion && observation.selectedAlpn == dns)
        data.text("dns_transport", observation.quic ? "DoQ selected" : "DoT selected");
    else if (!observation.dtlsVersion && dnsOffered)
        data.text("dns_transport", observation.quic ? "DoQ offered" : "DoT offered");
    else if (!observation.dtlsVersion && observation.destination.port == 853)
        data.text("dns_transport", observation.quic ? "Possible DoQ (port only)" : "Possible DoT (port only)");

    if (!observation.udp && !observation.quic)
    {
        const auto port = observation.destination.port;
        if (mqttOffered || observation.selectedAlpn == "mqtt")
            data.text("mqtt_tls_evidence", observation.selectedAlpn == "mqtt" ? "ALPN selected" : "ALPN offered");
        else if (port == 8883 || port == 1883)
            data.text("mqtt_tls_evidence", "Possible MQTT (port only)");
        if (amqpOffered || observation.selectedAlpn == "amqp")
            data.text("amqp_tls_evidence", observation.selectedAlpn == "amqp" ? "ALPN selected" : "ALPN offered");
        else if (port == 5671 || port == 5672)
            data.text("amqp_tls_evidence", "Possible AMQP (port only)");
        if (port == 6379 || port == 6380)
            data.text("redis_tls_evidence", "Possible Redis (port only)");
        if (port == 27017)
            data.text("mongodb_tls_evidence", "Possible MongoDB (port only)");
    }

    // Store transport-specific metadata with the observations to which it applies.
    if (observation.dtlsVersion)
    {
        data.value("dtls_version", observation.dtlsVersion);
        data.value("dtls_cookie_exchange", observation.dtlsCookie);
        data.text("dtls_visibility", "Cleartext epoch only; encrypted records unavailable");
    }
    if (observation.dtlsVersion || !c.srtpProfiles.empty() || c.selectedSrtpProfile >= 0)
    {
        data.array("srtp_offered_profiles", c.srtpProfiles);
        data.value("srtp_selected_profile", numeric(c.selectedSrtpProfile));
        data.text("srtp_evidence", "Protection profiles only; media use and authentication not established");
    }
    if (c.ssl2ErrorCode >= 0)
    {
        data.value("ssl2_error_code", c.ssl2ErrorCode);
        data.text("ssl2_error_name", ssl2ErrorName(c.ssl2ErrorCode));
        data.text("ssl2_error_sender", c.ssl2ErrorSide);
        data.value("ssl2_error_us", presentTime(c.ssl2ErrorUs));
    }
    if (observation.quic)
    {
        data.value("quic_version", observation.quicVersion);
        if (isQuicDraft(observation.quicVersion))
            data.value("quic_draft", observation.quicVersion & 255);
        if (observation.smbOffered)
            data.text("smb_quic_evidence", "SMB over QUIC offered by client ALPN");
        data.text("quic_original_dcid", observation.quicOriginalId);
        data.text("quic_client_scid", observation.quicClientId);
        data.text("quic_server_scid", observation.quicServerId);
        data.value("quic_retry", observation.quicRetry);
        data.text("quic_retry_scid", observation.quicRetryId);
        data.value("quic_retry_us", presentTime(observation.quicRetryUs));
        data.text("quic_visibility", "Initial hellos only; Handshake and application data encrypted");

        // CID matching associates visible paths without asserting encrypted path validation.
        std::string paths = "[";
        for (const auto& path : observation.quicPaths)
        {
            JsonObjectWriter entry(7, 160, true);
            entry.text("source_address", path.source.text());
            entry.value("source_port", path.source.port);
            entry.text("destination_address", path.destination.text());
            entry.value("destination_port", path.destination.port);
            entry.value("first_us", path.firstUs);
            entry.value("last_us", path.lastUs);
            entry.value("packets", path.packets);
            if (paths.size() > 1)
                paths += ',';
            paths += entry.dump();
        }
        data.raw("quic_paths", paths += ']');
        data.value("quic_paths_dropped", observation.quicPathsDropped);
        data.text("quic_path_evidence", "Visible connection ID; path validation unverified");
    }

    // Separate symmetric encryption, record MAC, key derivation, and authentication.
    const bool ssl2 = observation.serverHello && observation.version == Ssl20Version;
    const auto name = observation.cipherSelected() ? cipherName(observation.cipher) : "";
    if (ssl2)
    {
        // The client encrypts the master key to the server's RSA key, whatever cipher kind it chose.
        const auto kind = std::ranges::find(LegacyCiphers, observation.cipher, &LegacyCipher::id);
        if (!name.empty())
            summary.exchange = summary.authentication = "RSA";
        if (kind != std::end(LegacyCiphers))
        {
            summary.encryption = kind->encryption;
            summary.keyBits = kind->keyBits;
        }
        if (!c.sessionHit)
            data.text("ssl2_server_ciphers", c.serverCiphers.empty() ? "None" : c.serverCiphers);
    }
    else if (const auto with = name.find("_WITH_"); with != std::string::npos)
    {
        summary.exchange = name.substr(4, with - 4);
        if (summary.exchange.contains("ECDSA"))
            summary.authentication = "ECDSA";
        else if (summary.exchange.contains("RSA"))
            summary.authentication = "RSA";
        else if (summary.exchange.contains("DSS"))
            summary.authentication = "DSA";
        else if (summary.exchange.contains("PSK"))
            summary.authentication = "PSK";
        else if (summary.exchange.contains("anon"))
            summary.authentication = "Anonymous";
    }
    const bool aead = tls13 || name.contains("_GCM") || name.contains("_CCM") ||
        name.contains("POLY1305");
    for (const auto [token, bits] : {std::pair{"AES_128", 128}, {"AES_256", 256}, {"CHACHA20", 256},
        {"CAMELLIA_128", 128}, {"CAMELLIA_256", 256}, {"ARIA_128", 128}, {"ARIA_256", 256},
        {"SM4", 128}, {"RC4_128", 128}, {"RC4_40", 40}, {"RC2_CBC_40", 40}, {"IDEA_CBC", 128},
        {"3DES_EDE", 168}, {"DES40", 40}, {"DES_CBC_40", 40}, {"DES_CBC", 56}})
    {
        if (ssl2 || !name.contains(token))
            continue;
        summary.encryption = std::string_view(token) == "DES_CBC_40" ? "DES40" : token;
        summary.keyBits = bits;
        break;
    }
    if (name.contains("_WITH_NULL_"))
        summary.encryption = "NULL";
    for (const auto* mode : {"GCM", "CCM_8", "CCM", "CBC", "POLY1305"})
        if (name.contains(mode))
        {
            data.text("encryption_mode", mode);
            break;
        }
    for (const auto* hash : {"SHA512", "SHA384", "SHA256", "SHA", "MD5", "SM3"})
        if (name.ends_with(std::string("_") + hash))
        {
            summary.hash = std::string(hash) == "SHA" ? "SHA1" : hash;
            break;
        }
    data.text("record_mac", aead ? "AEAD" : summary.hash);
    const bool knownPrf = summary.hash == "SHA384" || summary.hash == "SHA256" ||
        summary.hash == "SHA1" || summary.hash == "MD5" || name.contains("_CCM");
    data.text("prf_hash", observation.serverHello && !tls13 && knownPrf ?
        (observation.version == Tls12Version ? (summary.hash == "SHA384" ? "SHA384" : "SHA256") :
            "Legacy protocol PRF") : "");
    data.text("hkdf_hash", tls13 ? summary.hash : "");
    if (tls13)
    {
        data.value("ems_selected", nullptr);
        data.value("secure_renegotiation", nullptr);
        summary.psk = c.selectedPsk >= 0 ? (c.groupId >= 0 ? "PSK + asymmetric" : "PSK only") :
            "PSK not selected";
        summary.exchange = c.groupId >= 0 ? (c.selectedPsk >= 0 ? "PSK + " : "") + c.group :
            c.selectedPsk >= 0 ? "PSK only" : "";
        summary.authentication = c.selectedPsk >= 0 ? "PSK selected" : "Encrypted; unknown";
        const auto encrypted = observation.dtlsVersion ? "Encrypted in DTLS 1.3" : "Encrypted in TLS 1.3";
        data.text("certificate_visibility", encrypted);
        data.text("handshake_signature_visibility", encrypted);
        data.text("client_authentication", "Encrypted; unknown");
        data.text("resumption", c.selectedPsk >= 0 ? "PSK selected; external PSK or resumption" : "PSK not selected");
    }
    else
    {
        data.text("certificate_visibility", "Visible messages only; absent or missed certificates remain unknown");
        data.text("client_authentication", c.clientCertificatePresented == 1 ? "Certificate presented; not confirmed" :
            c.clientCertificatePresented == 0 ? "Empty client certificate list" :
            c.certificateRequested == 1 ? "Requested; presentation not observed" : "Not observed");
        data.text("resumption", c.sessionHit ? "Server reported a session-ID hit; resumption selected" :
            !c.clientSession.empty() && c.clientSession == c.serverSession ?
            "Server echoed session ID; resumption selected" : "Not established from visible session IDs");
    }
    addNegotiationEvidence(data, c);
    data.text("key_exchange", summary.exchange);
    data.text("authentication", summary.authentication);
    data.text("encryption", summary.encryption);
    data.value("symmetric_key_bits", summary.keyBits ? Json(summary.keyBits) : Json(nullptr));
    data.text("psk_mode", summary.psk);

    // Cache parsing only. The journal decides whether the certificate still needs to be persisted.
    for (const auto [chain, field] : {
        std::pair{&c.serverCertificates, "server_certificates"}, {&c.clientCertificates, "client_certificates"}})
    {
        std::string fingerprints = "[";
        size_t position = 0;
        for (const auto& bytes : *chain)
        {
            const auto fingerprint = sha256(*bytes);
            auto found = certificates_.find(fingerprint);
            if (found == certificates_.end())
            {
                auto metadata = certificateMetadata(*bytes);
                metadata["sha256"] = fingerprint;
                auto text = metadata.dump(true);
                while (!order_.empty() && (certificates_.size() >= 2048 ||
                    certificateBytes_ + text.size() > 16 * 1024 * 1024))
                {
                    certificateBytes_ -= certificates_.at(order_.front()).size();
                    certificates_.erase(order_.front());
                    order_.pop_front();
                }
                order_.push_back(fingerprint);
                certificateBytes_ += text.size();
                found = certificates_.emplace(fingerprint, std::move(text)).first;
            }
            sink(fingerprint, found->second, *bytes);
            // Hexadecimal fingerprints need no JSON escaping.
            fingerprints += fingerprints.size() > 1 ? ",\"" : "\"";
            fingerprints += fingerprint;
            fingerprints += '"';
            summary.certificates.push_back({fingerprint, chain == &c.serverCertificates ? "server" : "client",
                position++});
            if (chain == &c.serverCertificates && summary.certificate.empty())
                summary.certificate = fingerprint;
        }
        data.raw(field, fingerprints += ']');
    }

    // Keep public authentication evidence seen before a STARTTLS or HTTP tunnel upgrade with the TLS observation.
    if (observation.application)
        for (const auto& [fieldName, value] : observation.application->fields.items())
            if (!data.contains(fieldName))
                data.value(fieldName, value);
    summary.json = data.dump();
    summary.indexed = indexEvidence(data);
    return summary;
}
}

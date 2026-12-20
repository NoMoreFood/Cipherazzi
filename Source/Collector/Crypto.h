#pragma once

#include "Model.h"
#include <deque>
#include <functional>
#include <iterator>
#include <optional>
#include <unordered_map>
#include "Json.h"

namespace Cipherazzi
{
// Evidence fields stored in their own journal columns so indexes and queries never parse the JSON document.
// Text holds what an SQL json_extract of the document returns, with TCP for a document that names no transport;
// the profile is a JSON array of ProfileFields.
struct IndexedEvidence
{
    std::string profile, transport;
    std::optional<std::string> groupClass, confirmation, httpHost;
    bool httpHosts{};
};

// Readiness assessment reads these fields, in this order; the viewer decodes the same list.
inline constexpr std::string_view ProfileFields[]{"transport", "selected_group_id", "group_class",
    "group_standardization", "classification_rule_version", "selected_psk_index", "handshake_signature",
    "client_handshake_signature", "negotiation_history_truncated", "evidence_source", "endpoint_confirmations"};

// The upsert and readiness projections preserve the last element separately.
static_assert(ProfileFields[std::size(ProfileFields) - 1] == "endpoint_confirmations");

IndexedEvidence indexEvidence(const Json& document);
IndexedEvidence indexEvidence(const JsonObjectWriter& document);

struct CryptoSummary
{
    struct CertificateReference
    {
        std::string sha256;
        std::string role;
        size_t position{};
    };
    std::string json, group, exchange, encryption, hash, authentication, psk, certificate;
    IndexedEvidence indexed;
    std::vector<CertificateReference> certificates;
    int keyBits{};
};

class CryptoCatalog
{
public:
    using CertificateSink = std::function<void(const std::string&, const std::string&, Bytes)>;
    CryptoSummary summarize(const Observation& observation, const CertificateSink& sink);
    void forget(const std::string& hash);

private:
    std::unordered_map<std::string, std::string> certificates_;
    std::deque<std::string> order_;
    size_t certificateBytes_{};
};

Json certificateMetadata(Bytes bytes);
std::string signatureClass(int id);
std::string sha256(Bytes bytes);
std::string alertName(int code);
}

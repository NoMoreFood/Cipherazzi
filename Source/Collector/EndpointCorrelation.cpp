#include "EndpointCorrelation.h"
#include <sqlite3.h>
#include <algorithm>
#include <stdexcept>
#include <unordered_set>

namespace Cipherazzi
{
static constexpr size_t CandidateLimit = 32;

EndpointCorrelation::EndpointCorrelation(JournalWriter& journal) : journal_(journal)
{
    auto* database = journal.database_.get();
    telemetry_ = Sqlite::prepare(database, "INSERT OR IGNORE INTO endpoint_events VALUES"
        "(?,?,?,?,?,?,?,?,?,?,?,?,?,(SELECT revision FROM metadata))");
    readCertMetadata_ = Sqlite::prepare(database, "SELECT metadata_json FROM certificates WHERE sha256=?");
    linkCert_ = Sqlite::prepare(database, "INSERT OR IGNORE INTO endpoint_certificates "
        "SELECT ?,sha256 FROM certificates WHERE sha256=?");
    linkEndpointCert_ = Sqlite::prepare(database, "INSERT OR IGNORE INTO endpoint_certificates VALUES(?,?)");
    writeDetail_ = Sqlite::prepare(database, "UPDATE endpoint_events SET detail_json=?,"
        "change_revision=(SELECT revision FROM metadata) WHERE id=? AND run_id=?");
    writeCorrelation_ = Sqlite::prepare(database, "UPDATE endpoint_events SET "
        "detail_json=json_set(detail_json,'$.correlation',?1),change_revision=(SELECT revision FROM metadata) "
        "WHERE id=?2 AND run_id=?3 AND json_extract(detail_json,'$.correlation') IS NOT ?1 RETURNING detail_json");

    // Candidate queries share their column order and the cutoff for ambiguous matches.
    auto candidates = [&](const std::string& predicate)
    {
        const auto query = R"SQL(
            SELECT flow_id,tls_version,cipher_id,crypto_json,
                source_pid,source_process_started_us,destination_pid,destination_process_started_us,
                source_address,source_port
            FROM connections WHERE run_id=?1 AND
                first_us>=?6 AND first_us<=?7 AND last_us>=?8 AND )SQL" + predicate +
            " LIMIT " + std::to_string(CandidateLimit);
        return Sqlite::prepare(database, query.c_str());
    };
    candidatesPartial_ = candidates(R"SQL(
            length(?12)>0 AND ?10>0 AND id IN (
                SELECT id FROM connections INDEXED BY connections_owner_source
                WHERE run_id=?1 AND source_pid=?9 AND last_us>=?8
                    AND source_process_started_us BETWEEN ?10-1000 AND ?10+1000
                UNION
                SELECT id FROM connections INDEXED BY connections_owner_destination
                WHERE run_id=?1 AND destination_pid=?9 AND last_us>=?8
                    AND destination_process_started_us BETWEEN ?10-1000 AND ?10+1000
            ) AND
            (((?11=0 OR destination_port=?11) AND (destination_address=?12 OR sni=?12 COLLATE NOCASE)) OR
            ((?11=0 OR source_port=?11) AND (source_address=?12 OR sni=?12 COLLATE NOCASE))))SQL");
    candidatesRaw_ = candidates(R"SQL(
            ((source_address=?2 AND source_port=?3 AND destination_address=?4 AND destination_port=?5) OR
                (source_address=?4 AND source_port=?5 AND destination_address=?2 AND destination_port=?3)))SQL");
    candidatesDefault_ = candidates(R"SQL(
            source_address=?2 AND source_port=?3 AND destination_address=?4 AND destination_port=?5)SQL");

    // Evidence and its indexed columns change together.
    constexpr auto update = "UPDATE connections SET crypto_json=?1,crypto_profile=?2,transport=?3,group_class=?4,"
        "handshake_confirmation=?5,http_host=?6,http_hosts=?7,change_revision=(SELECT revision FROM metadata) "
        "WHERE run_id=?8 AND flow_id=?9";
    updateConnectionCrypto_ = Sqlite::prepare(database, (std::string(update) + " AND crypto_json<>?1").c_str());
    readConnectionCrypto_ = Sqlite::prepare(database,
        "SELECT crypto_json FROM connections WHERE run_id=? AND flow_id=?");
    updateConnectionCryptoUnconditional_ = Sqlite::prepare(database, update);
}

void EndpointCorrelation::writeCrypto(const Sqlite::Statement& statement, const Json& crypto, int64_t flow)
{
    const auto indexed = indexEvidence(crypto);
    Sqlite::execute(statement, crypto.dump(), indexed.profile, indexed.transport, indexed.groupClass,
        indexed.confirmation, indexed.httpHost, indexed.httpHosts, journal_.runId_, flow);
}

namespace EndpointCorrelationDetail
{
// Summarizes what the endpoints matched to one connection reported about it.
const char* confirmationSummary(Json& crypto, bool raw)
{
    // Recompute the selected application if a late tuple collision removes an endpoint association.
    const auto& confirmations = crypto["endpoint_confirmations"];
    if (crypto.value("transport", "") == "QUIC")
    {
        if (std::ranges::any_of(confirmations, [](const Json& value)
        {
            return value.value("success", false) && value.value("selected_alpn", "") == "smb";
        }))
            crypto["smb_quic_selected_alpn"] = "smb";
        else
            crypto.erase("smb_quic_selected_alpn");
    }

    const bool success = std::ranges::any_of(confirmations,
        [](const Json& value) { return value.value("success", false); });
    const bool failure = std::ranges::any_of(confirmations,
        [](const Json& value) { return !value.value("success", false); });
    if (!success && !failure)
        return "Not confirmed by endpoint";
    if (raw)
        return success && failure ? "Conflicting endpoint encryption reports" :
            success ? "Endpoint reported encryption" : "Endpoint reported encryption failure";
    return success && failure ? "Conflicting endpoint outcomes" :
        success ? "Endpoint confirmed completion" : "Endpoint confirmed failure";
}

Json endpointConfirmation(const EndpointEvent& event, const Json& detail,
    std::string_view status, int client)
{
    const auto& report = *event.report;
    return {
        {"event_id", event.id}, {"provider", event.provider}, {"timestamp_us", event.timestampUs},
        {"pid", event.pid}, {"process_started_us", report.processStartedUs},
        {"process_scope", detail.value("process_scope", "endpoint")},
        {"observation", report.connection ? "connection" : "handshake"},
        {"local_role", client < 0 ? "Unknown" : client ? "Client" : "Server"}, {"success", report.success},
        {"match", status}, {"peer_verified", report.peerVerified},
        {"handshake_signature_id", report.signature < 0 ? Json(nullptr) : Json(report.signature)},
        {"handshake_signature", report.signature < 0 ? "" : signatureName(static_cast<uint16_t>(report.signature))},
        {"authentication_class", signatureClass(report.signature)}, {"selected_alpn", report.alpn},
        {"local_handshake_signature_id", report.localSignature < 0 ? Json(nullptr) :
            Json(report.localSignature)},
        {"local_handshake_signature", report.localSignature < 0 ? "" :
            signatureName(static_cast<uint16_t>(report.localSignature))},
        {"local_authentication_class", signatureClass(report.localSignature)},
        {"certificate_facts", detail.contains("assessment") ?
            detail["assessment"].value("certificate_facts", "") : std::string{}},
        {"server_certificates", detail.value("server_certificates", Json::array())},
        {"client_certificates", detail.value("client_certificates", Json::array())}
    };
}
}
using namespace EndpointCorrelationDetail;

void EndpointCorrelation::write(EndpointEvent& event)
{
    // A report's detail is parsed once; the steps below read and amend this copy.
    Json detail;
    if (event.report)
    {
        detail = Json::parse(event.detail);

        // Catalog endpoint certificates once; confirmation does not imply collector-side trust validation.
        Observation certificates;
        const auto& report = *event.report;
        if (!report.owner.serviceName.empty())
        {
            detail["service_name"] = report.owner.serviceName;
            if (report.raw)
                event.detail = detail.dump();
        }
        certificates.version = static_cast<uint16_t>(report.version);
        certificates.cipher = static_cast<uint16_t>(report.cipher);
        certificates.serverHello = report.success && report.cipher > 0;
        certificates.quic = report.quic;
        certificates.udp = report.udp;
        certificates.dtlsVersion = report.dtlsVersion;
        certificates.crypto.groupId = report.group;
        if (report.group >= 0)
            certificates.crypto.group = groupName(static_cast<uint16_t>(report.group));
        certificates.crypto.serverCertificates = event.report->serverCertificates;
        certificates.crypto.clientCertificates = event.report->clientCertificates;
        const auto summary = journal_.summarize(certificates);
        if (!report.raw)
        {
            // Unmatched public endpoint evidence is assessed without inventing a captured connection.
            auto crypto = Json::parse(summary.json);
            crypto["evidence_source"] = "Endpoint";
            crypto["transport"] = detail.value("transport", "Unknown");
            crypto["protocol"] = report.udp ? "DTLS" : "TLS";
            crypto["endpoint_confirmations"] = Json::array({endpointConfirmation(event, detail,
                "Endpoint report; packet association evaluated independently", report.roleKnown ? report.client : -1)});
            std::string facts;
            for (const auto& reference : summary.certificates)
            {
                const auto encoded = Sqlite::readText(readCertMetadata_, reference.sha256);
                if (!encoded)
                    continue;
                const auto metadata = Json::parse(*encoded);
                facts += (facts.empty() ? "" : ",") + reference.role;
                for (const auto* field : {"public_key_oid", "signature_oid", "public_key_class",
                    "certificate_signature_class"})
                    facts += "|" + metadata.value(field, "");
            }
            auto peer = report.peerName;
            if (peer.empty())
                peer = report.partial ? event.peer : (report.client ? report.remote : report.local).text();
            crypto["endpoint_confirmations"][0]["certificate_facts"] = facts;
            const auto localRole = detail.value("process_scope", "endpoint") == "application" ? "Unknown" :
                report.roleKnown ? report.client ? "Client" : "Server" : "Unknown";
            detail["assessment"] = {
                {"first_us", report.partial || report.connection ? event.timestampUs : report.startedUs},
                {"last_us", event.timestampUs}, {"tls_version", report.version},
                {"crypto", std::move(crypto)}, {"key_exchange", summary.exchange},
                {"authentication", summary.authentication}, {"certificate_facts", facts},
                {"group_name", summary.group},
                {"provider", event.provider}, {"local_role", localRole},
                {"process", report.owner.name}, {"path", report.owner.path},
                {"server_name", peer.empty() ? "Unknown peer" : peer},
                {"server_port", report.partial || report.client ? report.remote.port : report.local.port}
            };
            event.detail = detail.dump();
        }
    }
    Sqlite::execute(telemetry_, event.id.c_str(), journal_.runId_, event.timestampUs, event.provider.c_str(),
        event.kind.c_str(), event.result.c_str(), event.pid, event.peer.c_str(), event.port, event.protocol.c_str(),
        event.cipher.c_str(), event.certificateId.c_str(), event.detail.c_str());
    const bool inserted = sqlite3_changes(journal_.database_.get()) != 0;
    if (inserted && !event.certificateId.empty())
        Sqlite::execute(linkCert_, event.id.c_str(), event.certificateId.c_str());
    if (event.report && inserted)
    {
        for (const auto* field : {"server_certificates", "client_certificates"})
            for (const auto& value : detail.value(field, Json::array()))
                Sqlite::execute(linkEndpointCert_, event.id.c_str(), value.get<std::string>().c_str());
        if (!event.report->correlatable)
            return;
        if (pending_.size() >= 2048 || bytes_ + event.memory() > 16 * 1024 * 1024)
        {
            detail["correlation"] = "Endpoint matching capacity exceeded; no association asserted";
            event.detail = detail.dump();
            writeDetail(event);
            ++journal_.counters_.telemetryLost;
        }
        else
        {
            EndpointEvent pending = event;
            auto publicReport = std::make_shared<EndpointReport>(*event.report);
            publicReport->serverCertificates.clear();
            publicReport->clientCertificates.clear();
            pending.report = std::move(publicReport);
            bytes_ += pending.memory();
            pending_.push_back(
                {std::move(pending), std::chrono::steady_clock::now() + std::chrono::seconds(120)});
        }
    }
}

void EndpointCorrelation::writeDetail(const EndpointEvent& event)
{
    Sqlite::execute(writeDetail_, event.detail.c_str(), event.id.c_str(), journal_.runId_);
}

void EndpointCorrelation::resolve(bool final, const JournalBatch& batch)
{
    if (pending_.empty())
        return;

    // Recheck pending reports when their sockets change, or unconditionally at shutdown.
    std::unordered_set<FlowKey, FlowHash> dirty;
    std::unordered_set<uint16_t> ports;
    const bool hasPartial = !final && std::ranges::any_of(pending_,
        [](const auto& item) { return item.event.report->partial; });
    if (!final && !batch.clearOwners)
        for (const auto* observations : {&batch.observations, &batch.owners})
            for (const auto& observation : *observations)
                if (!observation.lifecycleOnly)
                {
                    dirty.insert(FlowKey::make(observation.source, observation.destination));
                    if (hasPartial)
                    {
                        ports.insert(observation.source.port);
                        ports.insert(observation.destination.port);
                    }
                }
    for (auto it = pending_.begin(); it != pending_.end();)
    {
        auto& event = it->event;
        const auto& report = *event.report;
        const bool expired = final || std::chrono::steady_clock::now() >= it->deadline;
        // Owners may be revoked even when the new PID is unknown. Filter only on stable socket fields.
        if (it->checked && !expired && !batch.clearOwners && (report.partial ?
            (report.remote.port ? !ports.contains(report.remote.port) : dirty.empty()) :
            !dirty.contains(FlowKey::make(report.local, report.remote))))
        {
            ++it;
            continue;
        }
        it->checked = true;
        const auto& source = report.client ? report.local : report.remote;
        const auto& destination = report.client ? report.remote : report.local;

        // Keep peer windows and socket tuples separate so each lookup can seek its matching index.
        auto* candidates = Sqlite::bind(report.partial ? candidatesPartial_ :
            report.raw ? candidatesRaw_ : candidatesDefault_, journal_.runId_);
        if (report.partial)
        {
            const auto peer = std::ranges::any_of(report.remote.address, [](uint8_t value) { return value != 0; }) ?
                report.remote.text() : report.peerName;
            Sqlite::bindAt(candidates, 9, event.pid, report.processStartedUs, report.remote.port, peer.c_str());
        }
        else
            Sqlite::bindAt(candidates, 2, source.text(), source.port, destination.text(), destination.port);
        Sqlite::bindAt(candidates, 6, report.startedUs - 250000, event.timestampUs + 100000,
            report.partial ? event.timestampUs - 2000000 : report.startedUs - 100000);
        int64_t flow = 0;
        bool matchedClient = report.client;
        size_t matches = 0, rows = 0;
        Json crypto;
        while (Sqlite::next(candidates))
        {
            ++rows;
            const bool localSource = report.raw && report.local.text() ==
                Sqlite::text(candidates, 8) &&
                report.local.port == sqlite3_column_int(candidates, 9);
            bool client = report.client;
            if (report.partial)
            {
                bool identities[2]{};
                for (int side = 0; side < 2; ++side)
                    identities[side] = report.processStartedUs > 0 &&
                        sqlite3_column_int64(candidates, 4 + side * 2) == event.pid &&
                        std::abs(sqlite3_column_int64(candidates, 5 + side * 2) -
                            report.processStartedUs) <= 1000;
                if (identities[0] == identities[1])
                    continue;
                client = identities[0];
                if (report.roleKnown && report.client != client)
                    continue;
            }
            const int pidColumn = (report.raw ? localSource : client) ? 4 : 6;
            const auto processStart = sqlite3_column_int64(candidates, pidColumn + 1);
            if (sqlite3_column_int64(candidates, pidColumn) != event.pid || !processStart ||
                std::abs(processStart - report.processStartedUs) > 1000 ||
                (report.version && sqlite3_column_int(candidates, 1) != report.version) ||
                (report.cipher && sqlite3_column_int(candidates, 2) != report.cipher))
                continue;
            auto data = Json::parse(Sqlite::text(candidates, 3));
            if (data.value("transport", "TCP") !=
                    (report.quic         ? "QUIC"
                            : report.udp ? "UDP"
                                         : "TCP") ||
                (report.raw ? data.value("protocol", "TLS") != "Unknown"
                            : data.value("protocol", "TLS") != (report.udp ? "DTLS" : "TLS")) ||
                (report.quic && data.value("quic_original_dcid", "") != report.quicId) ||
                (report.group >= 0 &&
                    (!data.contains("selected_group_id") || data["selected_group_id"] != report.group)))
                continue;
            ++matches;
            matchedClient = client;
            flow = sqlite3_column_int64(candidates, 0);
            crypto = std::move(data);
        }
        if (rows >= CandidateLimit)
            matches = 2;
        const std::string status = matches == 1 ? (report.partial ?
            "Unique provider, process lifetime, peer, timing, and parameters; socket not reported" : report.raw ?
            "Exact socket, process lifetime, and timing; algorithm reported by endpoint" :
            "Exact socket, process lifetime, timing, and parameters") :
            matches > 1 ? "Ambiguous matching connections; no association asserted" :
            expired ? "Unmatched socket, process lifetime, timing, or parameters" :
            "Awaiting exact socket and process-lifetime match";
        auto setDetail = [&](const auto& value)
        {
            const auto previousBytes = event.memory();
            event.detail = value;
            bytes_ = bytes_ - previousBytes + event.memory();
        };
        auto advance = [&]
        {
            if (expired)
            {
                bytes_ -= event.memory();
                it = pending_.erase(it);
            }
            else
                ++it;
        };
        if (!matches && !it->linkedFlow)
        {
            // Unassociated reports only change status; preserve their assessment without rebuilding its JSON.
            auto* update = Sqlite::bind(writeCorrelation_, status, event.id.c_str(), journal_.runId_);
            int result = sqlite3_step(update);
            if (result == SQLITE_ROW)
            {
                setDetail(Sqlite::text(update, 0));
                result = sqlite3_step(update);
            }
            if (result != SQLITE_DONE)
                throw std::runtime_error(sqlite3_errmsg(journal_.database_.get()));
            advance();
            continue;
        }
        auto detail = Json::parse(event.detail);
        detail["correlation"] = status;
        if (matches == 1)
        {
            auto confirmation = endpointConfirmation(event, detail, status, matchedClient);
            if (report.raw)
            {
                confirmation["protocol"] = "Raw";
                confirmation["algorithm"] = report.algorithm;
                confirmation["mode"] = report.mode;
                confirmation["key_bits"] = report.keyBits;
            }
            if (!crypto.contains("endpoint_confirmations"))
                crypto["endpoint_confirmations"] = Json::array();
            auto& confirmations = crypto["endpoint_confirmations"];
            auto found = std::ranges::find_if(confirmations.elements(), [&](const Json& value)
            {
                return value.value("event_id", "") == event.id;
            });
            if (found != confirmations.end())
                *found = std::move(confirmation);
            else if (confirmations.size() < 16)
                confirmations.push_back(std::move(confirmation));
            else
            {
                detail["correlation"] = "Connection endpoint evidence limit reached";
                flow = 0;
                ++journal_.counters_.telemetryLost;
            }
            if (flow)
            {
                crypto["handshake_confirmation"] = confirmationSummary(crypto, report.raw);
                writeCrypto(updateConnectionCrypto_, crypto, flow);
                detail["matched_flow_id"] = flow;
                detail["matched_run_id"] = journal_.runId_;
            }
        }
        if (it->linkedFlow && (matches != 1 || flow != it->linkedFlow))
        {
            // Late tuple reuse can invalidate an earlier association; remove only this event's evidence.
            if (const auto encoded = Sqlite::readText(readConnectionCrypto_, journal_.runId_, it->linkedFlow))
            {
                auto previous = Json::parse(*encoded);
                auto& confirmations = previous["endpoint_confirmations"];
                std::erase_if(confirmations.elements(), [&](const Json& value)
                {
                    return value.value("event_id", "") == event.id;
                });
                previous["handshake_confirmation"] = confirmationSummary(previous, report.raw);
                writeCrypto(updateConnectionCryptoUnconditional_, previous, it->linkedFlow);
            }
        }
        if (matches != 1 || !flow)
        {
            detail.erase("matched_flow_id");
            detail.erase("matched_run_id");
        }
        it->linkedFlow = matches == 1 ? flow : 0;
        const auto json = detail.dump();
        if (event.detail != json)
        {
            setDetail(json);
            writeDetail(event);
        }
        advance();
    }
}

}

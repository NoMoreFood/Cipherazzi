#pragma once

#include "Crypto.h"
#include "Retention.h"
#include "Sqlite.h"
#include <windows.h>
#include <filesystem>
#include <deque>
#include <memory>
#include <stop_token>
#include <unordered_set>

namespace Cipherazzi
{
namespace Tests { struct JournalAccess; }

struct JournalBatch
{
    std::vector<Observation> observations, owners;
    std::vector<EndpointEvent> events;
    bool clearOwners{};
    bool empty() const { return observations.empty() && owners.empty() && events.empty() && !clearOwners; }
};

class EndpointCorrelation;

// Constructed before capture starts; only the storage worker uses the connection and its transactional state.
class JournalWriter
{
public:
    JournalWriter(const std::filesystem::path& path, Counters& counters, const std::string& source,
        const std::string& processStatus, RetentionLimits retention);
    ~JournalWriter();
    static void replaceSchema(const std::filesystem::path& path, int version);
    void commit(JournalBatch& batch, std::string_view status, bool final, std::stop_token draining);
    void maintain(bool final = false);
    bool ownershipChanges(std::span<const OwnerChange> changes, JournalBatch& batch);
    bool heartbeatDue() const { return std::chrono::steady_clock::now() >= heartbeatDeadline_; }
    void rollback() noexcept;
    void close() { sessionLifetime_.reset(); }
    const std::string& runId() const { return runId_; }

private:
    friend class EndpointCorrelation;
    friend class HttpSpyStore;
    friend struct Tests::JournalAccess;
    CryptoSummary summarize(const Observation& observation);
    void begin(const std::stop_token& draining);
    void write(const Observation& observation);
    void recordIdentity(const Observation& observation, const std::string& destination, CryptoSummary& crypto);
    void writeOwners(const Observation& observation);
    void heartbeat(std::string_view status, bool stopped);
    Sqlite::Database database_;
    std::filesystem::path journalDirectory_;
    bool checkWalSpace_{};
    Sqlite::Statement insert_, session_, owners_, certificates_, certificateLinks_, lifecycle_;
    Sqlite::Statement priorCertificate_, priorHostKey_, certificateIdentity_;
    Sqlite::Statement ownerQueries_[5], clearOwners_;
    static constexpr size_t OwnerBatchLimit = 256;
    static constexpr size_t OwnerQueryVisitLimit = 256;
    struct OwnershipQuery
    {
        OwnerChange change;
        int64_t cursorUs{}, id{};
    };
    std::deque<OwnershipQuery> ownershipQueries_;
    int64_t maximumOwnershipDelayUs_{};
    CryptoCatalog catalog_;
    std::unordered_set<std::string> batchCertificates_;
    std::string repeatedLeaf_, repeatedIdentity_, lastHostKey_;
    uint64_t lastHostFlow_{};
    std::unique_ptr<Retention> retention_;
    Counters& counters_;
    std::string runId_;
    std::unique_ptr<void, decltype(&CloseHandle)> sessionLifetime_{nullptr, CloseHandle};
    std::unique_ptr<EndpointCorrelation> endpoints_;
    std::chrono::steady_clock::time_point heartbeatDeadline_{}, retentionDeadline_{};
    std::chrono::steady_clock::time_point optimizeDeadline_{std::chrono::steady_clock::now() + std::chrono::hours(1)};
};
}

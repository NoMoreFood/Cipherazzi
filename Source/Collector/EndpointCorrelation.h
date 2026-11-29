#pragma once

#include "JournalWriter.h"
#include <deque>

namespace Cipherazzi
{
// Owns pending matches; all database access occurs inside the journal writer's current transaction.
class EndpointCorrelation
{
public:
    explicit EndpointCorrelation(JournalWriter& journal);
    void write(EndpointEvent& event);
    void resolve(bool final, const JournalBatch& batch);

private:
    struct Pending
    {
        EndpointEvent event;
        std::chrono::steady_clock::time_point deadline;
        int64_t linkedFlow{};
        bool checked{};
    };
    void writeDetail(const EndpointEvent& event);
    void writeCrypto(const Sqlite::Statement& statement, const Json& crypto, int64_t flow);
    JournalWriter& journal_;
    Sqlite::Statement telemetry_, readCertMetadata_, linkCert_, linkEndpointCert_, writeDetail_, writeCorrelation_;
    Sqlite::Statement candidatesPartial_, candidatesRaw_, candidatesDefault_;
    Sqlite::Statement updateConnectionCrypto_, readConnectionCrypto_, updateConnectionCryptoUnconditional_;
    std::deque<Pending> pending_;
    size_t bytes_{};
};
}

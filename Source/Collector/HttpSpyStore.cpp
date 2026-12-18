#include "HttpSpyStore.h"
#include "JournalWriter.h"

#include <sqlite3.h>
#include <stdexcept>

namespace Cipherazzi
{
std::filesystem::path HttpSpyStore::pathFor(const std::filesystem::path& journal)
{
    return journal.parent_path() / L"HttpSpy" / journal.filename();
}

HttpSpyStore::HttpSpyStore(const std::filesystem::path& path, const JournalWriter& journal, const std::string& source,
    int days, uint64_t bytes, HttpSpyStatistics statistics) :
    runId_(journal.runId()), statistics_(std::move(statistics)), days_(days), bytes_(bytes)
{
    // An elevated collector keeps the folder private; replaying a capture without elevation stays with the user.
    auto absolute = std::filesystem::absolute(path);
    const bool administrative = FileSecurity::administrator();
    if (administrative)
    {
        // Create the private child with its final permissions and pin it before trusting anything inside.
        const auto parent = absolute.parent_path();
        const auto directory = std::filesystem::canonical(parent.parent_path()) / parent.filename();
        absolute = directory / absolute.filename();
        constexpr auto permissions = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        PSECURITY_DESCRIPTOR raw = nullptr;
        FileSecurity::require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            permissions, SDDL_REVISION_1, &raw, nullptr), "Build HTTP Spy permissions");
        std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), raw, FALSE};
        if (!CreateDirectoryW(directory.c_str(), &security))
            FileSecurity::require(GetLastError() == ERROR_ALREADY_EXISTS, "Create HTTP Spy directory");
        directory_ = FileSecurity::pinDirectory(directory);
        FileSecurity::requireAdministrativeOwner(directory);
        FileSecurity::requireAdministrativeWrites(directory);
        FileSecurity::applyDacl(directory, permissions);

        // Existing databases and SQLite sidecars may have protected permissions that ignore directory inheritance.
        for (const auto suffix : {L"", L"-wal", L"-shm", L"-journal"})
        {
            auto file = absolute;
            file += suffix;
            const auto attributes = GetFileAttributesW(file.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES)
            {
                const auto error = GetLastError();
                FileSecurity::require(error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND,
                    "Inspect HTTP Spy storage");
                continue;
            }
            if (attributes & FILE_ATTRIBUTE_DIRECTORY)
                throw std::runtime_error("HTTP Spy storage must use ordinary files");
            FileSecurity::requireAdministrativeOwner(file);
            FileSecurity::requireAdministrativeWrites(file);
            FileSecurity::applyDacl(file, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)");
        }
    }
    else
        std::filesystem::create_directories(absolute.parent_path());
    database_ = Sqlite::openWriter(utf8(absolute.wstring()), "Could not open the HTTP Spy database");
    auto* database = database_.get();
    if (administrative)
        FileSecurity::assignAdministrativeOwner(absolute);
    constexpr int InitialSchemaVersion = 1;
    constexpr int JournalIdentityVersion = 3;
    constexpr int ServiceNameVersion = 4;
    constexpr int StorePageSizeBytes = 8192;
    const auto application = Sqlite::scalar(database, "PRAGMA application_id");
    if (application != 0 && application != HttpSpyApplicationId)
        throw std::runtime_error("The selected HTTP Spy database belongs to another application");
    if (application == 0)
        Sqlite::initializeEmpty(database, StorePageSizeBytes, "The selected HTTP Spy database is not empty");

    // Deleted messages must not linger in free pages.
    Sqlite::execute(database, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; "
        "PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF;");
    auto* parent = journal.database_.get();
    const auto identity = Sqlite::readText(Sqlite::prepare(parent, "SELECT database_id FROM metadata WHERE id=1"));
    if (!identity || identity->empty())
        throw std::runtime_error("The capture journal has no identity");

    // QUIC sockets can close before HTTP/3 decryption. Match the original path of this exact flow.
    quicOwners_ = Sqlite::prepare(parent, R"SQL(
        SELECT source_pid,source_process,source_path,source_account,source_account_domain,source_service_name,
            destination_pid,destination_process,destination_service_name
        FROM connections WHERE run_id=? AND flow_id=? AND first_us=? AND transport='QUIC'
            AND source_address=? AND source_port=? AND destination_address=? AND destination_port=?
    )SQL");

    // Recheck the schema under the write lock. Upgrade, identity binding and version change are atomic.
    Sqlite::execute(database, "BEGIN IMMEDIATE");
    const auto version = Sqlite::scalar(database, "PRAGMA user_version");
    const auto fresh = Sqlite::scalar(database, "PRAGMA application_id") == 0;
    if (!fresh && (version < InitialSchemaVersion || version > HttpSpySchemaVersion))
        throw std::runtime_error("Unsupported HTTP Spy database schema");
    if (!fresh && version < JournalIdentityVersion)
    {
        // Older stores have only the immutable capture run IDs to prove their origin.
        auto runs = Sqlite::prepare(database, "SELECT run_id FROM sessions UNION SELECT run_id FROM exchanges");
        auto lookup = Sqlite::prepare(parent, "SELECT id FROM capture_sessions WHERE id=?");
        while (Sqlite::next(runs.get()))
            if (!Sqlite::readText(lookup, Sqlite::text(runs.get(), 0)))
                throw std::runtime_error("Cannot verify this legacy HTTP Spy store against the selected journal");
        if (version == InitialSchemaVersion)
            Sqlite::execute(database,
                "ALTER TABLE exchanges ADD COLUMN flow_started_us INTEGER NOT NULL DEFAULT 0;"
                "ALTER TABLE exchanges ADD COLUMN connection_client_port INTEGER NOT NULL DEFAULT 0;");
        Sqlite::execute(database, "ALTER TABLE store ADD COLUMN journal_id TEXT NOT NULL DEFAULT ''");
        Sqlite::execute(Sqlite::prepare(database, "UPDATE store SET journal_id=? WHERE id=1"), *identity);
    }
    if (!fresh && version < ServiceNameVersion)
        Sqlite::execute(database,
            "ALTER TABLE exchanges ADD COLUMN client_service_name TEXT NOT NULL DEFAULT '';"
            "ALTER TABLE exchanges ADD COLUMN server_service_name TEXT NOT NULL DEFAULT '';");
    Sqlite::execute(database, R"SQL(
        CREATE TABLE IF NOT EXISTS store (
            id INTEGER PRIMARY KEY CHECK(id=1), database_id TEXT NOT NULL, revision INTEGER NOT NULL,
            journal_id TEXT NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS sessions (
            run_id TEXT PRIMARY KEY, started_us INTEGER NOT NULL, updated_us INTEGER NOT NULL, source TEXT NOT NULL,
            tls_flows INTEGER NOT NULL DEFAULT 0, decoded_flows INTEGER NOT NULL DEFAULT 0,
            missing_secrets INTEGER NOT NULL DEFAULT 0, unsupported INTEGER NOT NULL DEFAULT 0,
            failed INTEGER NOT NULL DEFAULT 0, exchanges INTEGER NOT NULL DEFAULT 0,
            secrets INTEGER NOT NULL DEFAULT 0
        ) STRICT;
        CREATE TABLE IF NOT EXISTS exchanges (
            id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES sessions(run_id),
            flow_id INTEGER NOT NULL, sequence INTEGER NOT NULL,
            started_us INTEGER NOT NULL, request_end_us INTEGER, response_start_us INTEGER, ended_us INTEGER NOT NULL,
            client_address TEXT NOT NULL, client_port INTEGER NOT NULL,
            server_address TEXT NOT NULL, server_port INTEGER NOT NULL,
            client_pid INTEGER, client_process TEXT NOT NULL, client_path TEXT NOT NULL, client_account TEXT NOT NULL,
            server_pid INTEGER, server_process TEXT NOT NULL,
            client_service_name TEXT NOT NULL DEFAULT '', server_service_name TEXT NOT NULL DEFAULT '',
            transport TEXT NOT NULL, scheme TEXT NOT NULL, version TEXT NOT NULL, method TEXT NOT NULL,
            host TEXT NOT NULL, target TEXT NOT NULL, status INTEGER, reason TEXT NOT NULL,
            request_headers TEXT NOT NULL, response_headers TEXT NOT NULL, request_body BLOB, response_body BLOB,
            request_bytes INTEGER NOT NULL, response_bytes INTEGER NOT NULL, content_type TEXT NOT NULL,
            state TEXT NOT NULL, note TEXT NOT NULL,
            flow_started_us INTEGER NOT NULL DEFAULT 0, connection_client_port INTEGER NOT NULL DEFAULT 0,
            UNIQUE(run_id,flow_id,sequence)
        ) STRICT;
        CREATE INDEX IF NOT EXISTS exchanges_time ON exchanges(started_us DESC,id DESC);
        CREATE INDEX IF NOT EXISTS exchanges_ended ON exchanges(ended_us);
    )SQL");
    if (fresh)
        Sqlite::execute(Sqlite::prepare(database, "INSERT INTO store VALUES(1,lower(hex(randomblob(16))),0,?)"),
            *identity);
    if (Sqlite::readText(Sqlite::prepare(database, "SELECT journal_id FROM store WHERE id=1")) != identity)
        throw std::runtime_error("The HTTP Spy store belongs to another journal. Choose a new journal path.");
    Sqlite::execute(database, ("PRAGMA application_id=" + std::to_string(HttpSpyApplicationId) + ";"
        "PRAGMA user_version=" + std::to_string(HttpSpySchemaVersion) + "; COMMIT;").c_str());
    auto start = Sqlite::prepare(database,
        "INSERT OR IGNORE INTO sessions(run_id,started_us,updated_us,source) VALUES(?,?,?,?)");
    const auto started = nowUs();
    Sqlite::execute(start, runId_, started, nowUs(), source.c_str());
    upsert_ = Sqlite::prepare(database, R"SQL(
        INSERT INTO exchanges (run_id,flow_id,sequence,started_us,request_end_us,response_start_us,ended_us,
            client_address,client_port,server_address,server_port,client_pid,client_process,client_path,
            client_account,server_pid,server_process,client_service_name,server_service_name,
            transport,scheme,version,method,host,target,status,reason,
            request_headers,response_headers,request_body,response_body,request_bytes,response_bytes,content_type,
            state,note,flow_started_us,connection_client_port)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(run_id,flow_id,sequence) DO UPDATE SET
            started_us=excluded.started_us,request_end_us=excluded.request_end_us,
            response_start_us=excluded.response_start_us,ended_us=excluded.ended_us,
            client_pid=CASE WHEN @client_owner THEN excluded.client_pid ELSE exchanges.client_pid END,
            client_process=CASE WHEN @client_owner THEN excluded.client_process
                ELSE exchanges.client_process END,
            client_path=CASE WHEN @client_owner THEN excluded.client_path ELSE exchanges.client_path END,
            client_account=CASE WHEN @client_owner THEN excluded.client_account
                ELSE exchanges.client_account END,
            server_pid=CASE WHEN @server_owner THEN excluded.server_pid ELSE exchanges.server_pid END,
            server_process=CASE WHEN @server_owner THEN excluded.server_process
                ELSE exchanges.server_process END,
            client_service_name=CASE WHEN @client_owner THEN excluded.client_service_name
                ELSE exchanges.client_service_name END,
            server_service_name=CASE WHEN @server_owner THEN excluded.server_service_name
                ELSE exchanges.server_service_name END,
            transport=excluded.transport,scheme=excluded.scheme,version=excluded.version,method=excluded.method,
            host=excluded.host,target=excluded.target,status=excluded.status,reason=excluded.reason,
            request_headers=excluded.request_headers,response_headers=excluded.response_headers,
            request_body=excluded.request_body,response_body=excluded.response_body,
            request_bytes=excluded.request_bytes,response_bytes=excluded.response_bytes,
            content_type=excluded.content_type,state=excluded.state,note=excluded.note,
            flow_started_us=excluded.flow_started_us,connection_client_port=excluded.connection_client_port
    )SQL");
    owners_ = Sqlite::prepare(database, R"SQL(
        UPDATE exchanges SET
            client_pid=CASE WHEN ?12 THEN ?4 ELSE client_pid END,
            client_process=CASE WHEN ?12 THEN ?5 ELSE client_process END,
            client_path=CASE WHEN ?12 THEN ?6 ELSE client_path END,
            client_account=CASE WHEN ?12 THEN ?7 ELSE client_account END,
            server_pid=CASE WHEN ?13 THEN ?8 ELSE server_pid END,
            server_process=CASE WHEN ?13 THEN ?9 ELSE server_process END,
            client_service_name=CASE WHEN ?12 THEN ?10 ELSE client_service_name END,
            server_service_name=CASE WHEN ?13 THEN ?11 ELSE server_service_name END
        WHERE run_id=?1 AND flow_id=?2 AND sequence=?3
    )SQL");
    session_ = Sqlite::prepare(database, R"SQL(
        UPDATE sessions SET updated_us=?,tls_flows=?,decoded_flows=?,missing_secrets=?,unsupported=?,failed=?,
            exchanges=?,secrets=? WHERE run_id=?
    )SQL");
    revision_ = Sqlite::prepare(database, "UPDATE store SET revision=revision+1 WHERE id=1");
    if (administrative)
        for (const auto suffix : {L"-wal", L"-shm"})
        {
            auto sidecar = absolute;
            sidecar += suffix;
            if (std::filesystem::exists(sidecar))
                FileSecurity::assignAdministrativeOwner(sidecar);
        }
    nextMaintenance_ = std::chrono::steady_clock::now() + std::chrono::seconds(5);
}

HttpSpyStore::~HttpSpyStore() = default;

std::array<uint64_t, 7> HttpSpyStore::snapshot() const
{
    return statistics_ ? statistics_() : std::array<uint64_t, 7>{};
}

bool HttpSpyStore::due() const
{
    return std::chrono::steady_clock::now() >= nextStatistics_ && snapshot() != written_;
}

void HttpSpyStore::write(const HttpExchange& exchange)
{
    const auto account = exchange.clientOwner.account.empty() ? std::string{} :
        exchange.clientOwner.accountDomain.empty() ? exchange.clientOwner.account :
        exchange.clientOwner.accountDomain + "\\" + exchange.clientOwner.account;
    auto* statement = Sqlite::bind(exchange.ownersOnly ? owners_ : upsert_, runId_, exchange.flowId, exchange.sequence);
    int index = 4;
    if (!exchange.ownersOnly)
        index = Sqlite::bindAt(statement, index, exchange.startedUs,
            Sqlite::when(exchange.requestEndUs != 0, exchange.requestEndUs),
            Sqlite::when(exchange.responseStartUs != 0, exchange.responseStartUs),
            exchange.endedUs ? exchange.endedUs : exchange.startedUs, exchange.client.text(), exchange.client.port,
            exchange.server.text(), exchange.server.port);
    index = Sqlite::bindAt(statement, index, Sqlite::when(exchange.clientOwner.pid != 0, exchange.clientOwner.pid),
        exchange.clientOwner.name, exchange.clientOwner.path, account,
        Sqlite::when(exchange.serverOwner.pid != 0, exchange.serverOwner.pid), exchange.serverOwner.name,
        exchange.clientOwner.serviceName, exchange.serverOwner.serviceName);
    if (!exchange.ownersOnly)
        index = Sqlite::bindAt(statement, index, exchange.transport, exchange.scheme, exchange.version, exchange.method,
            exchange.host, exchange.target, Sqlite::when(exchange.status != 0, exchange.status), exchange.reason,
            exchange.requestHeaders, exchange.responseHeaders,
            Sqlite::when(exchange.requestBytes != 0, Bytes(exchange.requestBody)),
            Sqlite::when(exchange.responseBytes != 0, Bytes(exchange.responseBody)),
            static_cast<int64_t>(exchange.requestBytes), static_cast<int64_t>(exchange.responseBytes),
            exchange.contentType, exchange.state, exchange.note, exchange.flowStartedUs,
            exchange.connectionClientPort ? exchange.connectionClientPort : exchange.client.port);
    Sqlite::bindAt(statement, index, exchange.clientOwner.pid || exchange.clientOwner.ambiguous,
        exchange.serverOwner.pid || exchange.serverOwner.ambiguous);
    Sqlite::stepDone(statement);
}

void HttpSpyStore::commit(std::vector<HttpExchange>& exchanges, bool final)
{
    // One transaction publishes messages and the counters that explain the connections left undecoded.
    const auto counts = snapshot();
    if (exchanges.empty() && counts == written_ && !final)
        return;

    // The journal has committed this batch. Fill only missing owners, never overriding a conflicting binding.
    for (auto& exchange : exchanges)
    {
        auto& client = exchange.clientOwner;
        auto& server = exchange.serverOwner;
        const bool missingClient = !client.pid && !client.ambiguous;
        const bool missingServer = !server.pid && !server.ambiguous;
        if (exchange.transport != "QUIC" || (!missingClient && !missingServer))
            continue;
        auto* query = Sqlite::bind(quicOwners_, runId_, exchange.flowId, exchange.flowStartedUs,
            exchange.client.text(), exchange.client.port, exchange.server.text(), exchange.server.port);
        const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_reset)> reset(query, sqlite3_reset);
        if (!Sqlite::next(query))
            continue;
        if (missingClient && sqlite3_column_type(query, 0) != SQLITE_NULL)
        {
            client.pid = static_cast<uint32_t>(sqlite3_column_int64(query, 0));
            client.name = Sqlite::text(query, 1);
            client.path = Sqlite::text(query, 2);
            client.account = Sqlite::text(query, 3);
            client.accountDomain = Sqlite::text(query, 4);
            client.serviceName = Sqlite::text(query, 5);
        }
        if (missingServer && sqlite3_column_type(query, 6) != SQLITE_NULL)
        {
            server.pid = static_cast<uint32_t>(sqlite3_column_int64(query, 6));
            server.name = Sqlite::text(query, 7);
            server.serviceName = Sqlite::text(query, 8);
        }
    }
    Sqlite::execute(database_.get(), "BEGIN IMMEDIATE");
    try
    {
        for (const auto& exchange : exchanges)
            write(exchange);
        auto* session = Sqlite::bind(session_, nowUs());
        int index = 2;
        for (const auto count : counts)
            index = Sqlite::bindAt(session, index, static_cast<int64_t>(count));
        Sqlite::bindAt(session, index, runId_);
        Sqlite::stepDone(session);
        Sqlite::execute(revision_);
        Sqlite::execute(database_.get(), "COMMIT");
    }
    catch (...)
    {
        sqlite3_exec(database_.get(), "ROLLBACK", nullptr, nullptr, nullptr);
        throw;
    }
    constexpr auto StatisticsFlushInterval = std::chrono::seconds(2);
    written_ = counts;
    nextStatistics_ = std::chrono::steady_clock::now() + StatisticsFlushInterval;
    exchanges.clear();
}

void HttpSpyStore::maintain(bool final)
{
    constexpr auto MaintenanceInterval = std::chrono::seconds(5);
    constexpr int AgeDeleteBatchLimit = 512;
    constexpr int SizeCleanupPasses = 8;
    constexpr int SizeDeleteBatchLimit = 256;
    constexpr int PassVacuumPages = 256;
    constexpr int FinalVacuumPages = 128;

    const auto now = std::chrono::steady_clock::now();
    if (!final && now < nextMaintenance_)
        return;
    nextMaintenance_ = now + MaintenanceInterval;

    auto* database = database_.get();

    // Publish retained messages and their revision together, deferring cleanup while another writer is active.
    if (!Sqlite::beginMaintenance(database))
        return;
    int64_t removed = 0;
    try
    {
        // Age and size limits remove the oldest messages in bounded steps.
        if (days_)
        {
            auto expired = Sqlite::prepare(database, ("DELETE FROM exchanges WHERE id IN "
                // Imported packet times may predate the replay session by years.
                "(SELECT e.id FROM exchanges e JOIN sessions s ON s.run_id=e.run_id "
                "WHERE e.ended_us<?1 AND s.started_us<?1 ORDER BY e.ended_us LIMIT " +
                std::to_string(AgeDeleteBatchLimit) + ")").c_str());
            Sqlite::execute(expired, nowUs() - days_ * MicrosecondsPerDay);
            removed += sqlite3_changes(database);
        }
        for (int pass = 0; bytes_ && pass < SizeCleanupPasses; ++pass)
        {
            const auto livePages = Sqlite::scalar(database, "PRAGMA page_count") -
                Sqlite::scalar(database, "PRAGMA freelist_count");
            const auto live = livePages * Sqlite::scalar(database, "PRAGMA page_size");
            if (static_cast<uint64_t>(live) <= bytes_)
                break;
            Sqlite::execute(database, ("DELETE FROM exchanges WHERE id IN (SELECT id FROM exchanges ORDER BY id LIMIT " +
                std::to_string(SizeDeleteBatchLimit) + ")").c_str());
            const auto deleted = sqlite3_changes(database);
            removed += deleted;
            if (!deleted)
                break;
            Sqlite::execute(database, ("PRAGMA incremental_vacuum(" + std::to_string(PassVacuumPages) + ")").c_str());
        }
        if (removed)
            Sqlite::execute(database, "UPDATE store SET revision=revision+1 WHERE id=1");
        Sqlite::execute(database, "COMMIT");
    }
    catch (...)
    {
        sqlite3_exec(database, "ROLLBACK", nullptr, nullptr, nullptr);
        throw;
    }
    if (removed)
        Sqlite::execute(database, ("PRAGMA incremental_vacuum(" + std::to_string(FinalVacuumPages) + ")").c_str());
    sqlite3_wal_checkpoint_v2(database, nullptr, SQLITE_CHECKPOINT_PASSIVE, nullptr, nullptr);
}
}

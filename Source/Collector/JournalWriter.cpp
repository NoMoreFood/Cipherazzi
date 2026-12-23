#include "JournalWriter.h"
#include "EndpointCorrelation.h"
#include "Vpn.h"
#include <ws2tcpip.h>
#include <sqlite3.h>
#include <windows.h>
#include <random>
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace Cipherazzi
{
void Sqlite::DatabaseCloser::operator()(sqlite3* value) const { sqlite3_close_v2(value); }
void Sqlite::StatementCloser::operator()(sqlite3_stmt* value) const { sqlite3_finalize(value); }

Sqlite::Database Sqlite::openWriter(const std::string& path, const char* error)
{
    sqlite3* database = nullptr;
    const auto opened = sqlite3_open_v2(path.c_str(), &database,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, nullptr);
    Database writer(database);
    if (opened != SQLITE_OK)
        throw std::runtime_error(database ? sqlite3_errmsg(database) : error);
    sqlite3_busy_timeout(database, SqliteBusyTimeoutMs);
    return writer;
}

bool Sqlite::beginMaintenance(sqlite3* database)
{
    // Skip optional work when another writer holds the journal. Reserve the wait for pending writes.
    sqlite3_busy_timeout(database, 0);
    const auto result = sqlite3_exec(database, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr);
    sqlite3_busy_timeout(database, SqliteBusyTimeoutMs);
    if (result != SQLITE_OK && result != SQLITE_BUSY)
        throw std::runtime_error(sqlite3_errmsg(database));
    return result == SQLITE_OK;
}

static void configurePages(sqlite3* database, int pageSize)
{
    Sqlite::execute(database, ("PRAGMA page_size=" + std::to_string(pageSize) +
        "; PRAGMA auto_vacuum=INCREMENTAL").c_str());
}

void Sqlite::initializeEmpty(sqlite3* database, int pageSize, const char* error)
{
    if (scalar(database, "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'") != 0)
        throw std::runtime_error(error);
    configurePages(database, pageSize);
}

Sqlite::Statement Sqlite::prepare(sqlite3* database, const char* sql)
{
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(database, sql, -1, &statement, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(database));
    return Statement(statement);
}

void Sqlite::execute(sqlite3* database, const char* sql)
{
    if (sqlite3_exec(database, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(database));
}

int64_t Sqlite::scalar(sqlite3* database, const char* sql)
{
    return scalar(prepare(database, sql));
}

int64_t Sqlite::scalar(const Statement& statement)
{
    auto* query = Sqlite::bind(statement);
    if (sqlite3_step(query) != SQLITE_ROW)
        throw std::runtime_error(sqlite3_errmsg(sqlite3_db_handle(query)));
    const auto value = sqlite3_column_int64(query, 0);
    sqlite3_reset(query);
    return value;
}

bool Sqlite::next(sqlite3_stmt* statement)
{
    const int result = sqlite3_step(statement);
    if (result == SQLITE_ROW)
        return true;
    if (result == SQLITE_DONE)
        return false;
    const std::runtime_error error(sqlite3_errmsg(sqlite3_db_handle(statement)));
    sqlite3_reset(statement);
    throw error;
}

void Sqlite::stepDone(sqlite3_stmt* statement)
{
    if (sqlite3_step(statement) != SQLITE_DONE)
        throw std::runtime_error(sqlite3_errmsg(sqlite3_db_handle(statement)));
}

void JournalWriter::begin(const std::stop_token& draining)
{
    // At low disk space, require readers to release an oversized log before allowing another batch.
    constexpr uint64_t DiskReserveBytes = 256ULL * 1024 * 1024;
    if (checkWalSpace_)
    {
        const auto disk = std::filesystem::space(journalDirectory_);
        if (disk.available < std::min(DiskReserveBytes, disk.capacity / 10))
        {
            const auto result = sqlite3_wal_checkpoint_v2(database_.get(), "main", SQLITE_CHECKPOINT_TRUNCATE,
                nullptr, nullptr);
            if (result != SQLITE_OK)
                throw std::runtime_error("Journal disk space is low and the write-ahead log cannot be reclaimed");
            checkWalSpace_ = false;
        }
    }

    // The relay and the publisher also write the journal and can hold its lock for longer than the busy
    // timeout. The batch in hand is kept and the transaction retried; each attempt waits out that timeout.
    // Once a stop is requested the next refusal is final, so a writer that never lets go cannot hold up shutdown.
    for (;;)
    {
        const auto result = sqlite3_exec(database_.get(), "BEGIN IMMEDIATE", nullptr, nullptr, nullptr);
        if (result == SQLITE_OK)
            return;
        // Waiting cannot upgrade a stale read snapshot. Never spin on an immediate refusal.
        if (result != SQLITE_BUSY || draining.stop_requested() ||
            sqlite3_extended_errcode(database_.get()) == SQLITE_BUSY_SNAPSHOT)
            throw std::runtime_error(sqlite3_errmsg(database_.get()));
    }
}

static constexpr int JournalPageSizeBytes = 16384;

void JournalWriter::replaceSchema(const std::filesystem::path& path, int version)
{
    // Hold the exclusive lock from the identity check through the reset, then reopen normally for capture.
    auto writer = Sqlite::openWriter(utf8(path.wstring()), "Could not open database");
    auto* database = writer.get();
    Sqlite::execute(database, "PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE");
    if (version == CollectorSchemaVersion ||
        Sqlite::scalar(database, "PRAGMA application_id") != CollectorApplicationId ||
        Sqlite::scalar(database, "PRAGMA user_version") != version)
        return;

    // Leave WAL mode so SQLite can use the same page layout as a new journal during the reset.
    Sqlite::execute(database, "COMMIT; PRAGMA journal_mode=DELETE");
    configurePages(database, JournalPageSizeBytes);
    if (sqlite3_db_config(database, SQLITE_DBCONFIG_RESET_DATABASE, 1, nullptr) != SQLITE_OK)
        throw std::runtime_error("Could not reset the capture journal");
    Sqlite::execute(database, "VACUUM");
    sqlite3_db_config(database, SQLITE_DBCONFIG_RESET_DATABASE, 0, nullptr);
}

JournalWriter::JournalWriter(const std::filesystem::path& path, Counters& counters, const std::string& source,
    const std::string& processStatus, RetentionLimits retention) : counters_(counters)
{
    // A single connection owns all writes; WAL permits concurrent viewer reads.
    database_ = Sqlite::openWriter(utf8(path.wstring()), "Could not open database");
    journalDirectory_ = std::filesystem::absolute(path).parent_path();
    auto* database = database_.get();

    // Each observation write opens a cursor per index and builds records; keep them out of the process heap.
    constexpr int LookasideSlotBytes = 1200, LookasideSlots = 1024;
    sqlite3_db_config(database, SQLITE_DBCONFIG_LOOKASIDE, nullptr, LookasideSlotBytes, LookasideSlots);
    const auto applicationId = Sqlite::scalar(database, "PRAGMA application_id");
    const auto schemaVersion = Sqlite::scalar(database, "PRAGMA user_version");
    if (applicationId != 0 && applicationId != CollectorApplicationId)
        throw std::runtime_error("The selected database belongs to another application");
    if (applicationId != 0 && schemaVersion != CollectorSchemaVersion)
        throw std::runtime_error("Unsupported Cipherazzi database schema");

    // Keep handshake metadata within larger table pages and reclaim old captures incrementally.
    constexpr int JournalCacheSizeKilobytes = 16384;
    constexpr int JournalWalAutoCheckpointPages = 1000;
    if (applicationId == 0)
        Sqlite::initializeEmpty(database, JournalPageSizeBytes,
            "The selected database is not an empty Cipherazzi database");

    // Budget the page cache for metadata batches to reduce disk spills during each transaction.
    Sqlite::execute(database, ("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;"
        "PRAGMA trusted_schema=OFF; PRAGMA cache_size=-" + std::to_string(JournalCacheSizeKilobytes)).c_str());

    // Preserve SQLite's passive auto-checkpoint and track log growth without polling on ordinary commits.
    sqlite3_wal_hook(database, [](void* context, sqlite3* db, const char* name, int frames)
    {
        auto& writer = *static_cast<JournalWriter*>(context);
        writer.checkWalSpace_ = frames >= JournalWalAutoCheckpointPages;
        if (writer.checkWalSpace_)
            sqlite3_wal_checkpoint_v2(db, name, SQLITE_CHECKPOINT_PASSIVE, nullptr, nullptr);
        return SQLITE_OK;
    }, this);
    Sqlite::execute(database, "BEGIN IMMEDIATE");

    // Indexed evidence fields have their own columns, so no index, upsert, or query parses crypto_json.
    Sqlite::execute(database, R"SQL(
        CREATE TABLE IF NOT EXISTS metadata (
            id INTEGER PRIMARY KEY CHECK(id=1), database_id TEXT NOT NULL,
            schema_version INTEGER NOT NULL, revision INTEGER NOT NULL, observation_revision INTEGER NOT NULL DEFAULT 0
        ) STRICT;
        CREATE TABLE IF NOT EXISTS capture_sessions (
            id TEXT PRIMARY KEY, started_us INTEGER NOT NULL, updated_us INTEGER NOT NULL,
            stopped_us INTEGER, source TEXT NOT NULL, process_status TEXT NOT NULL, status TEXT NOT NULL,
            computer_name TEXT NOT NULL,
            packets INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
            capture_lost INTEGER NOT NULL DEFAULT 0, queue_lost INTEGER NOT NULL DEFAULT 0,
            truncated INTEGER NOT NULL DEFAULT 0, malformed INTEGER NOT NULL DEFAULT 0,
            fragments INTEGER NOT NULL DEFAULT 0, unsupported INTEGER NOT NULL DEFAULT 0,
            flow_limit INTEGER NOT NULL DEFAULT 0, reassembly_limit INTEGER NOT NULL DEFAULT 0,
            observations INTEGER NOT NULL DEFAULT 0, storage_lost INTEGER NOT NULL DEFAULT 0,
            process_events_lost INTEGER NOT NULL DEFAULT 0, active_flows INTEGER NOT NULL DEFAULT 0,
            buffered_bytes INTEGER NOT NULL DEFAULT 0, telemetry_lost INTEGER NOT NULL DEFAULT 0,
            change_revision INTEGER NOT NULL DEFAULT 0
        ) STRICT;
        CREATE TABLE IF NOT EXISTS connections (
            id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES capture_sessions(id),
            flow_id INTEGER NOT NULL, first_us INTEGER NOT NULL, last_us INTEGER NOT NULL,
            source_address TEXT NOT NULL, source_port INTEGER NOT NULL,
            destination_address TEXT NOT NULL, destination_port INTEGER NOT NULL, ip_version INTEGER NOT NULL,
            tls_version INTEGER, tls_name TEXT, cipher_id INTEGER, cipher_name TEXT,
            sni TEXT NOT NULL, offered_versions TEXT NOT NULL, offered_ciphers TEXT NOT NULL,
            offered_alpn TEXT NOT NULL, selected_alpn TEXT NOT NULL,
            state TEXT NOT NULL, detail TEXT NOT NULL, ech_offered INTEGER NOT NULL, retry_seen INTEGER NOT NULL,
            source_pid INTEGER, source_process TEXT NOT NULL, source_path TEXT NOT NULL,
            source_process_started_us INTEGER, source_evidence TEXT NOT NULL,
            source_account TEXT NOT NULL, source_account_domain TEXT NOT NULL, source_account_sid TEXT NOT NULL,
            source_service_name TEXT NOT NULL DEFAULT '',
            destination_pid INTEGER, destination_process TEXT NOT NULL, destination_path TEXT NOT NULL,
            destination_process_started_us INTEGER, destination_evidence TEXT NOT NULL,
            destination_account TEXT NOT NULL, destination_account_domain TEXT NOT NULL,
            destination_account_sid TEXT NOT NULL, destination_service_name TEXT NOT NULL DEFAULT '',
            crypto_json TEXT NOT NULL DEFAULT '{}', crypto_profile TEXT, transport TEXT, group_class TEXT,
            handshake_confirmation TEXT, http_host TEXT, http_hosts INTEGER NOT NULL DEFAULT 0,
            ownership_until_us INTEGER, loopback INTEGER NOT NULL DEFAULT 0, group_name TEXT NOT NULL DEFAULT '',
            key_exchange TEXT NOT NULL DEFAULT '', encryption TEXT NOT NULL DEFAULT '', key_bits INTEGER,
            hash_name TEXT NOT NULL DEFAULT '', authentication TEXT NOT NULL DEFAULT '',
            psk_mode TEXT NOT NULL DEFAULT '',
            certificate_sha256 TEXT NOT NULL DEFAULT '', hello_latency_us INTEGER, alert TEXT NOT NULL DEFAULT '',
            ended_us INTEGER, close_reason TEXT NOT NULL DEFAULT '',
            change_revision INTEGER NOT NULL DEFAULT 0,
            UNIQUE(run_id, flow_id)
        ) STRICT;

        CREATE INDEX IF NOT EXISTS connections_changes ON connections(change_revision);
        CREATE INDEX IF NOT EXISTS sessions_changes ON capture_sessions(change_revision);
        CREATE INDEX IF NOT EXISTS sessions_time ON capture_sessions(started_us DESC);

        -- The run cursor precedes the chart fields. Match the viewer's process expressions for covering reads.
        CREATE INDEX IF NOT EXISTS connections_run_analytics ON connections
            (run_id,first_us,id,tls_version,tls_name,group_name,alert,hello_latency_us,
                CASE WHEN source_pid=4 AND source_process='' AND source_path='' THEN 'System' ELSE source_process END,
                CASE WHEN destination_pid=4 AND destination_process='' AND destination_path=''
                    THEN 'System' ELSE destination_process END,
                group_class,transport,handshake_confirmation,coalesce(nullif(sni,''),http_host,''));

        -- SQLite appends the integer primary key to each index. A reverse scan pages newest observations first.
        CREATE INDEX IF NOT EXISTS connections_first_us ON connections(first_us);
        CREATE INDEX IF NOT EXISTS connections_protocol_time ON connections(tls_name,first_us);
        CREATE INDEX IF NOT EXISTS connections_owner_tuple ON connections
            (run_id,source_address,source_port,destination_address,destination_port,last_us);
        CREATE INDEX IF NOT EXISTS connections_owner_source ON connections(run_id,source_pid,last_us)
            WHERE source_pid IS NOT NULL;
        CREATE INDEX IF NOT EXISTS connections_owner_destination ON connections(run_id,destination_pid,last_us)
            WHERE destination_pid IS NOT NULL;
        CREATE INDEX IF NOT EXISTS connections_leaf_history ON connections(
            coalesce(nullif(sni,''),destination_address) COLLATE NOCASE,destination_port,transport,first_us)
            WHERE certificate_sha256<>'';
        CREATE INDEX IF NOT EXISTS connections_ssh_history ON connections(
            destination_address,destination_port,first_us) WHERE tls_name='SSH 2.0';
        CREATE TABLE IF NOT EXISTS certificates (
            sha256 TEXT PRIMARY KEY, metadata_json TEXT NOT NULL, der BLOB NOT NULL,
            change_revision INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS connection_certificates (
            run_id TEXT NOT NULL, flow_id INTEGER NOT NULL, role TEXT NOT NULL, chain_index INTEGER NOT NULL,
            sha256 TEXT NOT NULL REFERENCES certificates(sha256), change_revision INTEGER NOT NULL,
            PRIMARY KEY(run_id,flow_id,role,chain_index),
            FOREIGN KEY(run_id,flow_id) REFERENCES connections(run_id,flow_id)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS endpoint_events (
            id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES capture_sessions(id), timestamp_us INTEGER NOT NULL,
            provider TEXT NOT NULL, kind TEXT NOT NULL, result TEXT NOT NULL, pid INTEGER NOT NULL,
            peer TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL, cipher TEXT NOT NULL,
            certificate_id TEXT NOT NULL, detail_json TEXT NOT NULL, change_revision INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS certificates_changes ON certificates(change_revision);
        CREATE INDEX IF NOT EXISTS connection_certificates_changes ON connection_certificates(change_revision);
        CREATE INDEX IF NOT EXISTS connection_certificates_hash ON connection_certificates(sha256);
        CREATE INDEX IF NOT EXISTS endpoint_events_changes ON endpoint_events(change_revision);
        CREATE INDEX IF NOT EXISTS endpoint_events_time_id ON endpoint_events(timestamp_us DESC,id DESC);
        CREATE INDEX IF NOT EXISTS endpoint_events_run ON endpoint_events(run_id);
    )SQL");
    Sqlite::execute(database, ("INSERT OR IGNORE INTO metadata(id,database_id,schema_version,revision) "
        "VALUES(1,lower(hex(randomblob(16)))," + std::to_string(CollectorSchemaVersion) + ",0);"
        "PRAGMA application_id=" + std::to_string(CollectorApplicationId) + ";"
        "PRAGMA user_version=" + std::to_string(CollectorSchemaVersion) + ";").c_str());

    // Publish the journal schema and retention state together.
    retention_ = std::make_unique<Retention>(database, retention);
    Sqlite::execute(database, "COMMIT");

    // Use immutable run identifiers so independent imports cannot overwrite flows.
    runId_ = std::to_string(nowUs()) + "-" + std::to_string(GetCurrentProcessId()) + "-" +
        std::to_string(std::random_device{}());
    sessionLifetime_.reset(CreateMutexW(nullptr, FALSE, sessionMutexName(runId_).c_str()));
    if (!sessionLifetime_)
        throw std::runtime_error("Could not establish the capture session lifetime");
    wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD computerSize = MAX_COMPUTERNAME_LENGTH + 1;
    const auto computerName = GetComputerNameW(computer, &computerSize) ? utf8(computer) : std::string{};
    auto start = Sqlite::prepare(database, "INSERT INTO capture_sessions"
        "(id,started_us,updated_us,source,process_status,computer_name,status) VALUES(?,?,?,?,?,?,'running')");
    const auto started = nowUs();
    Sqlite::execute(start, runId_, started, nowUs(), source.c_str(), processStatus.c_str(), computerName);

    insert_ = Sqlite::prepare(database, R"SQL(
        INSERT INTO connections (
            run_id,flow_id,first_us,last_us,source_address,source_port,destination_address,destination_port,
            ip_version,tls_version,tls_name,cipher_id,cipher_name,sni,offered_versions,offered_ciphers,
            offered_alpn,selected_alpn,state,detail,ech_offered,retry_seen,
            source_pid,source_process,source_path,source_process_started_us,source_evidence,
            source_account,source_account_domain,source_account_sid,source_service_name,
            destination_pid,destination_process,destination_path,destination_process_started_us,destination_evidence,
            destination_account,destination_account_domain,destination_account_sid,destination_service_name,
            crypto_json,crypto_profile,transport,group_class,handshake_confirmation,http_host,http_hosts,
            ownership_until_us,loopback,group_name,key_exchange,encryption,key_bits,hash_name,authentication,psk_mode,
            certificate_sha256,hello_latency_us,alert,ended_us,close_reason,change_revision
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
            ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
            (SELECT revision FROM metadata))
        ON CONFLICT(run_id,flow_id) DO UPDATE SET
            last_us=excluded.last_us,tls_version=excluded.tls_version,tls_name=excluded.tls_name,
            cipher_id=excluded.cipher_id,cipher_name=excluded.cipher_name,sni=excluded.sni,
            offered_versions=excluded.offered_versions,offered_ciphers=excluded.offered_ciphers,
            offered_alpn=excluded.offered_alpn,selected_alpn=excluded.selected_alpn,state=excluded.state,
            detail=excluded.detail,ech_offered=excluded.ech_offered,retry_seen=excluded.retry_seen,
            crypto_json=CASE WHEN json_type(connections.crypto_profile,'$[#-1]')='array'
                THEN json_set(excluded.crypto_json,'$.endpoint_confirmations',
                    json_extract(connections.crypto_json,'$.endpoint_confirmations'),
                    '$.handshake_confirmation',connections.handshake_confirmation)
                ELSE excluded.crypto_json END,
            crypto_profile=CASE WHEN json_type(connections.crypto_profile,'$[#-1]')='array'
                THEN json_set(excluded.crypto_profile,'$[#-1]',json_extract(connections.crypto_profile,'$[#-1]'))
                ELSE excluded.crypto_profile END,
            handshake_confirmation=CASE WHEN json_type(connections.crypto_profile,'$[#-1]')='array'
                THEN connections.handshake_confirmation ELSE excluded.handshake_confirmation END,
            transport=excluded.transport,group_class=excluded.group_class,http_host=excluded.http_host,
            http_hosts=excluded.http_hosts,ownership_until_us=excluded.ownership_until_us,loopback=excluded.loopback,
            group_name=excluded.group_name,key_exchange=excluded.key_exchange,encryption=excluded.encryption,
            key_bits=excluded.key_bits,hash_name=excluded.hash_name,authentication=excluded.authentication,
            psk_mode=excluded.psk_mode,certificate_sha256=excluded.certificate_sha256,
            hello_latency_us=excluded.hello_latency_us,alert=excluded.alert,
            ended_us=coalesce(excluded.ended_us,connections.ended_us),
            close_reason=CASE WHEN excluded.close_reason<>'' THEN excluded.close_reason
                ELSE connections.close_reason END,
            change_revision=excluded.change_revision
    )SQL");
    session_ = Sqlite::prepare(database, R"SQL(
        UPDATE capture_sessions SET updated_us=?,stopped_us=?,status=?,packets=?,bytes=?,capture_lost=?,
            queue_lost=?,truncated=?,malformed=?,fragments=?,unsupported=?,flow_limit=?,reassembly_limit=?,
            observations=?,storage_lost=?,process_events_lost=?,active_flows=?,buffered_bytes=?,telemetry_lost=?,
            change_revision=(SELECT revision FROM metadata) WHERE id=?
    )SQL");
    // Compare with the latest earlier presentation in retained history, excluding updates of this flow.
    priorCertificate_ = Sqlite::prepare(database, R"SQL(
        SELECT certificate_sha256 FROM connections
        WHERE certificate_sha256<>'' AND coalesce(nullif(sni,''),destination_address)=?1 COLLATE NOCASE
            AND destination_port=?2 AND transport=?6 AND (first_us,id)<(?3,coalesce(
                (SELECT id FROM connections WHERE run_id=?4 AND flow_id=?5),9223372036854775807))
        ORDER BY first_us DESC,id DESC LIMIT 1
    )SQL");
    priorHostKey_ = Sqlite::prepare(database, R"SQL(
        SELECT CASE WHEN run_id=?4 AND flow_id=?6 AND ?7<>'' THEN ?7
            WHEN json_valid(crypto_json) THEN CASE WHEN json_extract(crypto_json,'$.ssh_roles_known')=1
                THEN json_extract(crypto_json,'$.ssh_host_key_sha256') END END AS fingerprint FROM connections
        WHERE tls_name='SSH 2.0' AND destination_address=?1 AND destination_port=?2
            AND (first_us,id)<(?3,coalesce(
                (SELECT id FROM connections WHERE run_id=?4 AND flow_id=?5),9223372036854775807))
            AND length(fingerprint)=64
        ORDER BY first_us DESC,id DESC LIMIT 1
    )SQL");
    certificateIdentity_ = Sqlite::prepare(database, R"SQL(
        SELECT json_extract(c.metadata_json,'$.spki_sha256'),json_extract(c.metadata_json,'$.not_after_us'),
            json_extract(p.metadata_json,'$.spki_sha256'),
            nullif(json_extract(c.metadata_json,'$.issuer'),'')<>nullif(json_extract(p.metadata_json,'$.issuer'),'')
        FROM certificates c LEFT JOIN certificates p ON p.sha256=?2 AND json_valid(p.metadata_json)
        WHERE c.sha256=?1 AND json_valid(c.metadata_json)
    )SQL");
    certificates_ = Sqlite::prepare(database,
        "INSERT OR IGNORE INTO certificates VALUES(?,?,?,(SELECT revision FROM metadata))");
    certificateLinks_ = Sqlite::prepare(database, R"SQL(
        INSERT INTO connection_certificates VALUES(?,?,?,?,?,(SELECT revision FROM metadata))
        ON CONFLICT(run_id,flow_id,role,chain_index) DO UPDATE SET
            sha256=excluded.sha256,change_revision=excluded.change_revision
        WHERE connection_certificates.sha256<>excluded.sha256
    )SQL");
    lifecycle_ = Sqlite::prepare(database, "UPDATE connections SET ended_us=?,close_reason=?,"
        "change_revision=(SELECT revision FROM metadata) WHERE run_id=? AND flow_id=?");
    owners_ = Sqlite::prepare(database, R"SQL(
        UPDATE connections SET
            source_pid=CASE WHEN ?22 THEN ?1 ELSE source_pid END,
            source_process=CASE WHEN ?22 THEN ?2 ELSE source_process END,
            source_path=CASE WHEN ?22 THEN ?3 ELSE source_path END,
            source_process_started_us=CASE WHEN ?22 THEN ?4 ELSE source_process_started_us END,
            source_evidence=CASE WHEN ?22 THEN ?5 ELSE source_evidence END,
            source_account=CASE WHEN ?22 THEN ?6 ELSE source_account END,
            source_account_domain=CASE WHEN ?22 THEN ?7 ELSE source_account_domain END,
            source_account_sid=CASE WHEN ?22 THEN ?8 ELSE source_account_sid END,
            source_service_name=CASE WHEN ?22 THEN ?9 ELSE source_service_name END,
            destination_pid=CASE WHEN ?23 THEN ?10 ELSE destination_pid END,
            destination_process=CASE WHEN ?23 THEN ?11 ELSE destination_process END,
            destination_path=CASE WHEN ?23 THEN ?12 ELSE destination_path END,
            destination_process_started_us=CASE WHEN ?23 THEN ?13 ELSE destination_process_started_us END,
            destination_evidence=CASE WHEN ?23 THEN ?14 ELSE destination_evidence END,
            destination_account=CASE WHEN ?23 THEN ?15 ELSE destination_account END,
            destination_account_domain=CASE WHEN ?23 THEN ?16 ELSE destination_account_domain END,
            destination_account_sid=CASE WHEN ?23 THEN ?17 ELSE destination_account_sid END,
            destination_service_name=CASE WHEN ?23 THEN ?18 ELSE destination_service_name END,
            change_revision=(SELECT revision FROM metadata)
        WHERE run_id=?19 AND flow_id=?20 AND last_us<=?21 AND COALESCE(ownership_until_us,0)<=?24 AND (
            (?22 AND (source_pid,source_process,source_path,source_process_started_us,
                source_evidence,source_account,source_account_domain,source_account_sid,source_service_name)
                IS NOT (?1,?2,?3,?4,?5,?6,?7,?8,?9)) OR
            (?23 AND (destination_pid,destination_process,destination_path,destination_process_started_us,
                destination_evidence,destination_account,destination_account_domain,destination_account_sid,
                destination_service_name) IS NOT (?10,?11,?12,?13,?14,?15,?16,?17,?18)))
    )SQL");

    // Page affected identities through indexes without holding the process evidence mutex or a write transaction.
    const std::array<std::string, 5> ownerPredicates{
        "source_address=?5 AND source_port=?6 AND destination_address=?7 AND destination_port=?8",
        "source_address=?7 AND source_port=?8 AND destination_address=?5 AND destination_port=?6",
        "source_pid=?5", "destination_pid=?5", "1=1"};
    for (size_t index = 0; index < ownerPredicates.size(); ++index)
    {
        const std::string time = index == 4 ? "first_us" : "last_us";
        const std::string eligible = index < 4 ?
            "last_us>=?9 AND (last_us>=?2 OR ownership_until_us>=?2)" : time + ">=?2";
        const auto sql = "SELECT id,flow_id,first_us,last_us,ip_version,source_address,source_port,"
            "destination_address,destination_port,source_pid,source_process_started_us,"
            "destination_pid,destination_process_started_us,transport,ownership_until_us "
            "FROM connections WHERE run_id=?1 AND " + eligible + " AND "
            "(" + time + ",id)>(?3,?4) AND ip_version<>0 AND tls_name<>'IPsec' AND " +
            "transport IN ('TCP','UDP','DTLS','QUIC') AND " +
            ownerPredicates[index] + " ORDER BY " + time + ",id LIMIT " + std::to_string(OwnerBatchLimit);
        ownerQueries_[index] = Sqlite::prepare(database, sql.c_str());
    }
    clearOwners_ = Sqlite::prepare(database, R"SQL(
        UPDATE connections SET source_pid=NULL,source_process='',source_path='',source_process_started_us=NULL,
            source_evidence='',source_account='',source_account_domain='',source_account_sid='',source_service_name='',
            destination_pid=NULL,destination_process='',destination_path='',destination_process_started_us=NULL,
            destination_evidence='',destination_account='',destination_account_domain='',destination_account_sid='',
            destination_service_name='',change_revision=(SELECT revision FROM metadata)
        WHERE run_id=? AND ip_version<>0 AND tls_name<>'IPsec' AND (
            source_service_name<>'' OR destination_service_name<>'' OR
            (source_pid,source_process,source_path,source_process_started_us,source_evidence,
                source_account,source_account_domain,source_account_sid) IS NOT (NULL,'','',NULL,'','','','') OR
            (destination_pid,destination_process,destination_path,destination_process_started_us,destination_evidence,
                destination_account,destination_account_domain,destination_account_sid)
                IS NOT (NULL,'','',NULL,'','','',''))
    )SQL");

    // Seed bounded planner statistics before capture starts; contention can defer optional maintenance.
    sqlite3_exec(database, "PRAGMA optimize=0x10002", nullptr, nullptr, nullptr);
    endpoints_ = std::make_unique<EndpointCorrelation>(*this);
}

CryptoSummary JournalWriter::summarize(const Observation& observation)
{
    return catalog_.summarize(observation, [this](const std::string& hash, const std::string& metadata, Bytes der)
    {
        // Other collectors can prune the last link between batches. Only this transaction guarantees presence.
        if (batchCertificates_.insert(hash).second)
            Sqlite::execute(certificates_, hash, metadata, der);
    });
}

void JournalWriter::recordIdentity(const Observation& o, const std::string& destination, CryptoSummary& crypto)
{
    Json identity = Json::object();
    std::string key, previous;
    bool first{}, repeated{};
    if (!crypto.certificate.empty())
    {
        const auto& service = o.sni.empty() ? destination : o.sni;
        const auto leaf = Sqlite::readText(priorCertificate_, service, o.destination.port, o.firstUs, runId_,
            o.flowId, crypto.indexed.transport);
        first = !leaf;
        repeated = leaf && *leaf == crypto.certificate;

        // Only an exact match of both leaves can reuse an unchanged comparison. The indexed lookup still
        // resolves service, time ordering, same-flow updates and retention independently on every presentation.
        if (repeated && repeatedLeaf_ == crypto.certificate)
        {
            crypto.json.pop_back();
            crypto.json += repeatedIdentity_;
            return;
        }
        auto* query = Sqlite::bind(certificateIdentity_, crypto.certificate, leaf);
        const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_reset)> reset(query, sqlite3_reset);
        if (!Sqlite::next(query))
            return;

        // Compare public keys independently of certificate reissuance or a change of issuer.
        if (const auto* current = Sqlite::text(query, 0))
            key = current;
        if (sqlite3_column_type(query, 1) == SQLITE_INTEGER)
            identity["expires_us"] = sqlite3_column_int64(query, 1);
        if (const auto* prior = Sqlite::text(query, 2))
            previous = prior;
        if (sqlite3_column_int(query, 3))
            identity["issuer_changed"] = true;
        if (leaf && *leaf != crypto.certificate)
            identity["previous_certificate_sha256"] = *leaf;
    }
    else if (o.protocol == Observation::Protocol::Ssh && o.ssh->rolesKnown && !o.ssh->hostKeySha256.empty())
    {
        key = o.ssh->hostKeySha256;
        previous = Sqlite::readText(priorHostKey_, destination, o.destination.port, o.firstUs,
            runId_, o.flowId, lastHostFlow_, lastHostKey_).value_or("");
        first = previous.empty();
        lastHostKey_ = key;
        lastHostFlow_ = o.flowId;
    }
    else
        return;

    identity["key_status"] = key.empty() || (!first && previous.empty()) ? "Unavailable" :
        first ? "First seen" : previous == key ? "Unchanged" : "Changed";
    if (!key.empty())
        identity["key_sha256"] = key;
    if (!previous.empty() && previous != key)
        identity["previous_key_sha256"] = previous;

    // Keep the original serialized evidence intact and attach the comparison to this observation.
    crypto.json.pop_back();
    const auto suffix = ",\"server_identity\":" + identity.dump(true) + "}";
    crypto.json += suffix;
    if (repeated)
    {
        repeatedLeaf_ = crypto.certificate;
        repeatedIdentity_ = suffix;
    }
}

void JournalWriter::write(const Observation& o)
{
    if (o.lifecycleOnly)
    {
        Sqlite::execute(lifecycle_, o.endedUs, o.closeReason.c_str(), runId_, o.flowId);
        return;
    }

    // Keep late ownership queries within an indexed range covering every callback delay in this run.
    if (o.ownershipUntilUs > 0 && o.ownershipUntilUs > o.lastUs)
    {
        constexpr auto maximum = std::numeric_limits<int64_t>::max();
        const auto delay = o.lastUs < 0 && o.ownershipUntilUs > maximum + o.lastUs ?
            maximum : o.ownershipUntilUs - o.lastUs;
        maximumOwnershipDelayUs_ = std::max(maximumOwnershipDelayUs_, delay);
    }
    auto crypto = summarize(o);
    const bool tls = o.protocol == Observation::Protocol::Tls;
    const auto protocol = tls ? versionName(o.dtlsVersion ? o.dtlsVersion : o.version) : protocolName(o.protocol);
    const auto cipher = o.protocol == Observation::Protocol::Ssh1 ? o.ssh->selected[2] :
        o.protocol == Observation::Protocol::Ssh ?
        (o.ssh->selected[2] == o.ssh->selected[3] ? o.ssh->selected[2] : "Directional ciphers; see SSH evidence") :
        tls && o.cipherSelected() ? cipherName(o.cipher) : "";
    // The observation, its summary, and these locals outlive the step, so their text is bound without copies.
    using Text = Sqlite::Unchanged;
    const auto source = o.source.text(), destination = o.destination.text(), alert = alertName(o.crypto.alertCode);
    if (!crypto.certificate.empty() || o.protocol == Observation::Protocol::Ssh)
        recordIdentity(o, destination, crypto);
    auto* statement = Sqlite::bind(insert_);
    int index = Sqlite::bindAt(statement, 1, Text{runId_}, o.flowId, o.firstUs, o.lastUs, Text{source},
        o.source.port, Text{destination}, o.destination.port, o.source.family,
        Sqlite::when(tls && o.serverHello, o.version), Text{protocol}, Sqlite::when(tls && o.cipherSelected(),
            o.cipher), Text{cipher}, Text{o.sni}, Text{o.offeredVersions}, Text{o.offeredCiphers},
        Text{o.offeredAlpn}, Text{o.selectedAlpn}, Text{o.state}, Text{o.detail}, o.echOffered, o.retrySeen);
    for (const auto* owner : {&o.sourceOwner, &o.destinationOwner})
        index = Sqlite::bindAt(statement, index, Sqlite::when(owner->pid != 0, owner->pid), Text{owner->name},
            Text{owner->path}, Sqlite::when(owner->startedUs != 0, owner->startedUs), Text{owner->evidence},
            Text{owner->account}, Text{owner->accountDomain}, Text{owner->accountSid}, Text{owner->serviceName});
    const auto& indexed = crypto.indexed;
    Sqlite::bindAt(statement, index, Text{crypto.json}, Text{indexed.profile}, indexed.transport,
        indexed.groupClass, indexed.confirmation, indexed.httpHost, indexed.httpHosts, o.ownershipUntilUs,
        o.loopback, Text{crypto.group}, Text{crypto.exchange}, Text{crypto.encryption},
        Sqlite::when(crypto.keyBits != 0, crypto.keyBits), Text{crypto.hash},
        Text{crypto.authentication}, Text{crypto.psk}, Text{crypto.certificate},
        Sqlite::when(o.crypto.clientHelloUs > 0 && o.crypto.serverHelloUs >= o.crypto.clientHelloUs,
            o.crypto.serverHelloUs - o.crypto.clientHelloUs), Text{alert},
        Sqlite::when(o.endedUs != 0, o.endedUs), Text{o.closeReason});
    Sqlite::stepDone(statement);

    // Apply ownership as a complete identity so a correction cannot retain another process's name or account.
    writeOwners(o);

    // Preserve each presented chain's role and order while sharing its original certificate bytes.
    for (const auto& certificate : crypto.certificates)
        Sqlite::execute(certificateLinks_, runId_, o.flowId, certificate.role, certificate.position,
            certificate.sha256);
}

void JournalWriter::heartbeat(std::string_view status, bool stopped)
{
    const auto updated = nowUs();
    auto* statement = Sqlite::bind(session_, updated, stopped ? std::optional{nowUs()} : std::nullopt, status);
    int index = 4;
    for (const auto* count : {&counters_.packets, &counters_.bytes, &counters_.captureLost, &counters_.queueLost,
        &counters_.truncated, &counters_.malformed, &counters_.fragments, &counters_.unsupported,
        &counters_.flowLimit, &counters_.reassemblyLimit, &counters_.observations, &counters_.storageLost,
        &counters_.processEventsLost, &counters_.activeFlows, &counters_.bufferedBytes, &counters_.telemetryLost})
        index = Sqlite::bindAt(statement, index, static_cast<int64_t>(count->load(std::memory_order_relaxed)));
    Sqlite::bindAt(statement, index, runId_);
    Sqlite::stepDone(statement);
}

void JournalWriter::writeOwners(const Observation& observation)
{
    const bool source = observation.sourceOwner.pid || observation.sourceOwner.ambiguous;
    const bool destination = observation.destinationOwner.pid || observation.destinationOwner.ambiguous;
    if (!source && !destination)
        return;
    auto* statement = Sqlite::bind(owners_);
    int index = 1;
    const Owner empty;
    for (const auto* proposed : {&observation.sourceOwner, &observation.destinationOwner})
    {
        const auto& owner = proposed->ambiguous ? empty : *proposed;
        index = Sqlite::bindAt(statement, index, Sqlite::when(owner.pid != 0, owner.pid), owner.name.c_str(),
            owner.path.c_str(), Sqlite::when(owner.startedUs != 0, owner.startedUs), owner.evidence.c_str(),
            owner.account.c_str(), owner.accountDomain.c_str(), owner.accountSid.c_str(), owner.serviceName.c_str());
    }
    Sqlite::bindAt(statement, index, runId_, observation.flowId, observation.lastUs, source, destination,
        observation.ownershipUntilUs);
    Sqlite::stepDone(statement);
}

bool JournalWriter::ownershipChanges(std::span<const OwnerChange> changes, JournalBatch& batch)
{
    for (const auto& change : changes)
    {
        if ((!change.flow && !change.pid) || ownershipQueries_.size() >= OwnerChangeLimit)
        {
            // Saturation loses the affected set, so revoke identities instead of silently dropping corrections.
            if (change.flow || change.pid)
                ++counters_.processEventsLost;
            ownershipQueries_.clear();
            ownershipQueries_.push_back({});
            batch.clearOwners = true;
            return false;
        }
        ownershipQueries_.push_back({change});
    }

    struct Candidate
    {
        int64_t id{};
        Observation observation;
    };
    for (size_t visited = 0; !ownershipQueries_.empty() && visited < OwnerQueryVisitLimit &&
        batch.owners.size() < OwnerBatchLimit; ++visited)
    {
        auto& query = ownershipQueries_.front();
        std::vector<Candidate> candidates;
        const auto& change = query.change;
        const bool all = !change.flow && !change.pid;
        const auto first = all ? 4 : change.flow ? 0 : 2;
        for (int index = first; index < first + (all ? 1 : 2); ++index)
        {
            auto* statement = Sqlite::bind(ownerQueries_[index], runId_, change.sinceUs, query.cursorUs, query.id);
            if (!all)
                Sqlite::bindAt(statement, 9, change.sinceUs > maximumOwnershipDelayUs_ ?
                    change.sinceUs - maximumOwnershipDelayUs_ : 0);
            if (change.flow)
                Sqlite::bindAt(statement, 5, change.flow->a.text(), change.flow->a.port,
                    change.flow->b.text(), change.flow->b.port);
            else if (change.pid)
                Sqlite::bindAt(statement, 5, change.pid);
            while (Sqlite::next(statement))
            {
                Candidate candidate;
                candidate.id = sqlite3_column_int64(statement, 0);
                auto& observation = candidate.observation;
                observation.flowId = sqlite3_column_int64(statement, 1);
                observation.firstUs = sqlite3_column_int64(statement, 2);
                observation.lastUs = sqlite3_column_int64(statement, 3);
                observation.ownershipUntilUs = sqlite3_column_int64(statement, 14);
                auto endpoint = [&](int address, int port)
                {
                    Endpoint value;
                    value.family = static_cast<uint8_t>(sqlite3_column_int(statement, 4));
                    value.port = static_cast<uint16_t>(sqlite3_column_int(statement, port));
                    const auto* text = Sqlite::text(statement, address);
                    if (!text || InetPtonA(value.family == 6 ? AF_INET6 : AF_INET, text, value.address.data()) != 1)
                        throw std::runtime_error("The journal contains an invalid network address.");
                    return value;
                };
                observation.source = endpoint(5, 6);
                observation.destination = endpoint(7, 8);
                observation.sourceOwner.pid = static_cast<uint32_t>(sqlite3_column_int64(statement, 9));
                observation.sourceOwner.startedUs = sqlite3_column_int64(statement, 10);
                observation.destinationOwner.pid = static_cast<uint32_t>(sqlite3_column_int64(statement, 11));
                observation.destinationOwner.startedUs = sqlite3_column_int64(statement, 12);
                if (change.flow)
                    observation.ownerSides = observation.source == change.flow->a ? change.sides :
                        static_cast<uint8_t>(((change.sides & 1) << 1) | ((change.sides & 2) >> 1));
                else if (change.pid)
                    observation.ownerSides = static_cast<uint8_t>((observation.sourceOwner.pid == change.pid ? 1 : 0) |
                        (observation.destinationOwner.pid == change.pid ? 2 : 0));
                const auto* transport = Sqlite::text(statement, 13);
                const std::string_view recorded = transport ? transport : "";
                observation.quic = recorded == "QUIC";
                observation.udp = observation.quic || recorded == "UDP" || recorded == "DTLS";
                candidates.push_back(std::move(candidate));
            }
            sqlite3_reset(statement);
        }

        // Merge both endpoint directions before advancing the shared time and row cursor.
        const auto position = [all](const Candidate& candidate)
        {
            return std::pair{all ? candidate.observation.firstUs : candidate.observation.lastUs, candidate.id};
        };
        std::ranges::sort(candidates, {}, position);
        auto cursor = std::pair{query.cursorUs, query.id};
        const auto initialSize = batch.owners.size();
        for (auto& candidate : candidates)
        {
            const auto next = position(candidate);
            if (next <= cursor)
                continue;
            if (batch.owners.size() == OwnerBatchLimit)
                break;
            cursor = next;
            batch.owners.push_back(std::move(candidate.observation));
        }
        query.cursorUs = cursor.first;
        query.id = cursor.second;
        if (batch.owners.size() != initialSize)
            ownershipQueries_.push_back(query);
        ownershipQueries_.pop_front();
    }
    return ownershipQueries_.empty();
}

JournalWriter::~JournalWriter() = default;

void JournalWriter::maintain(bool final)
{
    constexpr auto RetentionCatchUpInterval = std::chrono::milliseconds(100);
    constexpr auto RetentionIdleInterval = std::chrono::milliseconds(5000);
    constexpr auto OptimizeInterval = std::chrono::hours(1);

    // Maintenance runs between transactions and shares the writer's certificate inventory.
    const auto now = std::chrono::steady_clock::now();
    if (final || now >= retentionDeadline_)
    {
        const bool more = retention_->maintain(nowUs(), runId_,
            [this](const std::string& hash) { catalog_.forget(hash); });
        retentionDeadline_ = std::chrono::steady_clock::now() +
            (more ? RetentionCatchUpInterval : RetentionIdleInterval);
    }
    if (final || now >= optimizeDeadline_)
    {
        sqlite3_exec(database_.get(), "PRAGMA optimize", nullptr, nullptr, nullptr);
        optimizeDeadline_ = std::chrono::steady_clock::now() + OptimizeInterval;
    }
}

void JournalWriter::commit(JournalBatch& batch, std::string_view status, bool final, std::stop_token draining)
{
    constexpr auto IdleHeartbeatInterval = std::chrono::seconds(5);
    constexpr auto ActiveHeartbeatInterval = std::chrono::seconds(1);

    // One transaction publishes observations, owner refinements, correlations, health, and their durable cursor.
    begin(draining);
    batchCertificates_.clear();
    repeatedLeaf_.clear();
    lastHostKey_.clear();
    Sqlite::execute(database_.get(), "UPDATE metadata SET revision=revision+1 WHERE id=1");
    const auto changes = sqlite3_total_changes64(database_.get());
    for (const auto& observation : batch.observations)
        write(observation);
    for (const auto& observation : batch.owners)
        writeOwners(observation);
    if (batch.clearOwners)
        Sqlite::execute(clearOwners_, runId_);
    for (auto& event : batch.events)
        endpoints_->write(event);
    endpoints_->resolve(final, batch);
    if (sqlite3_total_changes64(database_.get()) != changes)
        Sqlite::execute(database_.get(), "UPDATE metadata SET observation_revision=revision WHERE id=1");
    heartbeat(status, final);
    Sqlite::execute(database_.get(), "COMMIT");

    // Idle journals write health less often while remaining within the reader's freshness interval.
    heartbeatDeadline_ = std::chrono::steady_clock::now() +
        (batch.empty() ? IdleHeartbeatInterval : ActiveHeartbeatInterval);
}

void JournalWriter::rollback() noexcept
{
    sqlite3_exec(database_.get(), "ROLLBACK", nullptr, nullptr, nullptr);
}
}

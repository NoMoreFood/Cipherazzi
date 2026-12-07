#include "Retention.h"
#include <windows.h>
#include <sqlite3.h>
#include <algorithm>
#include <limits>
#include <memory>
#include <stdexcept>
#include <vector>
#include <string>

namespace Cipherazzi
{
std::wstring sessionMutexName(std::string_view runId)
{
    return L"Global\\Cipherazzi.Capture." + std::wstring(runId.begin(), runId.end());
}

static constexpr int RowDeleteBatchLimit = 256;
static constexpr int SecondaryDeleteBatchLimit = 32;
static constexpr int IncrementalVacuumPages = 128;
static constexpr int64_t QuietPeriodUs = 5 * MicrosecondsPerMinute;

Retention::Retention(sqlite3* database, RetentionLimits limits) : database_(database), limits_(limits)
{
    const char* schema = R"SQL(
        CREATE TABLE IF NOT EXISTS replication_consumers (
            target_id TEXT PRIMARY KEY, acknowledged_revision INTEGER NOT NULL CHECK(acknowledged_revision>=0),
            updated_us INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS retention_state (
            id INTEGER PRIMARY KEY CHECK(id=1), checked_us INTEGER NOT NULL,
            deleted_connections INTEGER NOT NULL, deleted_events INTEGER NOT NULL,
            live_bytes INTEGER NOT NULL, blocked INTEGER NOT NULL, days INTEGER NOT NULL,
            max_bytes INTEGER NOT NULL, replication_required INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS connections_retention_activity ON connections
            (max(last_us,coalesce(ended_us,last_us)),id);
        CREATE TABLE IF NOT EXISTS endpoint_certificates (
            event_id TEXT NOT NULL REFERENCES endpoint_events(id), sha256 TEXT NOT NULL REFERENCES certificates(sha256),
            PRIMARY KEY(event_id,sha256)
        ) STRICT;
        CREATE INDEX IF NOT EXISTS endpoint_certificates_hash ON endpoint_certificates(sha256);
        CREATE TEMP TABLE IF NOT EXISTS retention_ids(id INTEGER PRIMARY KEY);
        CREATE TEMP TABLE IF NOT EXISTS retention_events(id TEXT PRIMARY KEY);
    )SQL";
    Sqlite::execute(database_, schema);
    Sqlite::execute(database_, ("INSERT OR IGNORE INTO retention_state VALUES(1,0,0,0,0,0," +
        std::to_string(DefaultRetentionDays) + "," + std::to_string(DefaultRetentionBytes) + ",0)").c_str());

    // Maintenance repeats every 100 ms while catching up, so its statements are compiled once.
    running_ = Sqlite::prepare(database, "SELECT id FROM capture_sessions WHERE stopped_us IS NULL AND id<>?");
    recover_ = Sqlite::prepare(database, "UPDATE capture_sessions SET stopped_us=updated_us,status='interrupted',"
        "active_flows=0,buffered_bytes=0,change_revision=(SELECT revision FROM metadata) WHERE id=?");
    pageSize_ = Sqlite::prepare(database, "PRAGMA page_size");
    pageCount_ = Sqlite::prepare(database, "PRAGMA page_count");
    freePages_ = Sqlite::prepare(database, "PRAGMA freelist_count");
    safeRevision_ = Sqlite::prepare(database, limits_.replicationRequired ?
        "SELECT coalesce(min(acknowledged_revision),0) FROM replication_consumers" :
        "SELECT coalesce((SELECT min(acknowledged_revision) FROM replication_consumers),revision) FROM metadata");

    // Name the activity-ordered index and the join order: planner statistics gathered while the journal was
    // small would otherwise read every observation of a session on each pass.
    const auto rowLimit = std::to_string(RowDeleteBatchLimit);
    const auto secondaryLimit = std::to_string(SecondaryDeleteBatchLimit);
    candidates_ = Sqlite::prepare(database, (std::string(R"SQL(
        SELECT c.id FROM connections c INDEXED BY connections_retention_activity
            CROSS JOIN capture_sessions s ON s.id=c.run_id
        WHERE max(c.last_us,coalesce(c.ended_us,c.last_us))<? AND
            (max(c.last_us,coalesce(c.ended_us,c.last_us))<?2 OR s.stopped_us<?2) AND
            (c.ended_us IS NOT NULL OR s.stopped_us IS NOT NULL)
            AND c.change_revision<=? AND NOT EXISTS
                (SELECT 1 FROM connection_certificates l WHERE l.run_id=c.run_id AND l.flow_id=c.flow_id
                    AND l.change_revision>?)
            AND (? OR (? AND max(c.last_us,coalesce(c.ended_us,c.last_us))<? AND s.started_us<?))
        ORDER BY max(c.last_us,coalesce(c.ended_us,c.last_us)),c.id LIMIT )SQL") + rowLimit).c_str());
    remember_ = Sqlite::prepare(database, "INSERT INTO retention_ids VALUES(?)");
    events_ = Sqlite::prepare(database, (std::string(R"SQL(
        SELECT e.id FROM endpoint_events e INDEXED BY endpoint_events_time_id
            CROSS JOIN capture_sessions s ON s.id=e.run_id
        WHERE e.timestamp_us<? AND e.change_revision<=? AND
            (? OR (? AND e.timestamp_us<? AND s.started_us<?))
        ORDER BY e.timestamp_us LIMIT )SQL") + rowLimit).c_str());
    eventId_ = Sqlite::prepare(database, "INSERT INTO retention_events VALUES(?)");
    orphanIds_ = Sqlite::prepare(database, (std::string(R"SQL(
        SELECT sha256 FROM certificates p WHERE p.change_revision<=? AND NOT EXISTS
            (SELECT 1 FROM connection_certificates l WHERE l.sha256=p.sha256)
            AND NOT EXISTS (SELECT 1 FROM endpoint_certificates e WHERE e.sha256=p.sha256) LIMIT )SQL") +
        secondaryLimit).c_str());
    orphan_ = Sqlite::prepare(database, "DELETE FROM certificates WHERE sha256=?");
    sessions_ = Sqlite::prepare(database, (std::string(R"SQL(
        DELETE FROM capture_sessions WHERE id IN (
            SELECT s.id FROM capture_sessions s WHERE s.id<>? AND s.stopped_us<?
                AND s.change_revision<=? AND (? OR (? AND s.started_us<?))
                AND NOT EXISTS(SELECT 1 FROM connections c WHERE c.run_id=s.id)
                AND NOT EXISTS(SELECT 1 FROM endpoint_events e WHERE e.run_id=s.id) LIMIT )SQL") +
        secondaryLimit + ")").c_str());
    status_ = Sqlite::prepare(database,
        "UPDATE retention_state SET checked_us=?,deleted_connections=deleted_connections+?,"
        "deleted_events=deleted_events+?,live_bytes=?,blocked=?,days=?,max_bytes=?,replication_required=? WHERE id=1");
}

bool Retention::maintain(int64_t timestampUs, std::string_view currentRun,
    const std::function<void(const std::string&)>& forget)
{
    // Short transactions reclaim completed observations without waiting on a remote server.
    // Another writer can hold the journal for longer than the busy timeout; cleanup then waits for its next pass.
    const auto begun = sqlite3_exec(database_, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr);
    if (begun == SQLITE_BUSY)
        return false;
    if (begun != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(database_));

    // OS handles outlive delayed heartbeats and disappear when a collector exits, including after a crash.
    const auto running = Sqlite::bind(running_, currentRun);
    std::vector<std::string> abandoned;
    while (Sqlite::next(running))
    {
        const std::string id = Sqlite::text(running, 0);
        const auto owner = OpenMutexW(SYNCHRONIZE, FALSE, sessionMutexName(id).c_str());
        if (owner)
            CloseHandle(owner);
        else if (GetLastError() == ERROR_FILE_NOT_FOUND)
            abandoned.push_back(id);
    }
    if (!abandoned.empty())
    {
        Sqlite::execute(database_,
            "UPDATE metadata SET revision=revision+1,observation_revision=revision+1 WHERE id=1");
        for (const auto& id : abandoned)
            Sqlite::execute(recover_, id.c_str());
    }
    const auto pageSize = Sqlite::scalar(pageSize_);
    const auto liveBytes = (Sqlite::scalar(pageCount_) - Sqlite::scalar(freePages_)) * pageSize;
    const bool overSize = limits_.bytes && static_cast<uint64_t>(liveBytes) > limits_.bytes;
    const auto safeRevision = Sqlite::scalar(safeRevision_);
    const auto age = limits_.days ? timestampUs - limits_.days * MicrosecondsPerDay : 0;
    const auto quiet = timestampUs - QuietPeriodUs;
    const auto cutoff = safeRevision && (limits_.days || overSize) ?
        (overSize ? quiet : std::min(quiet, age)) : std::numeric_limits<int64_t>::min();

    // When oversized, a completed session's quiet period also bounds future-dated replay activity.
    const auto horizon = overSize && safeRevision ? std::numeric_limits<int64_t>::max() : cutoff;
    const auto candidates = Sqlite::bind(candidates_, horizon, cutoff, safeRevision, safeRevision, overSize,
        limits_.days != 0, age, age);
    Sqlite::execute(database_, "DELETE FROM retention_ids");
    while (Sqlite::next(candidates))
        Sqlite::execute(remember_, sqlite3_column_int64(candidates, 0));
    Sqlite::execute(database_, R"SQL(
        DELETE FROM connection_certificates WHERE (run_id,flow_id) IN
            (SELECT run_id,flow_id FROM connections WHERE id IN(SELECT id FROM retention_ids));
        DELETE FROM connections WHERE id IN(SELECT id FROM retention_ids);
    )SQL");
    const auto connections = sqlite3_changes(database_);
    const auto events = Sqlite::bind(events_, cutoff, safeRevision, overSize, limits_.days != 0, age, age);
    Sqlite::execute(database_, "DELETE FROM retention_events");
    while (Sqlite::next(events))
        Sqlite::execute(eventId_, Sqlite::text(events, 0));
    Sqlite::execute(database_, "DELETE FROM endpoint_certificates WHERE event_id IN(SELECT id FROM retention_events);"
        "DELETE FROM endpoint_events WHERE id IN(SELECT id FROM retention_events)");
    const auto deletedEvents = sqlite3_changes(database_);
    std::vector<std::string> removed;
    if (limits_.days || overSize)
    {
        const auto orphanIds = Sqlite::bind(orphanIds_, safeRevision);
        while (Sqlite::next(orphanIds))
            removed.emplace_back(Sqlite::text(orphanIds, 0));
    }
    for (const auto& hash : removed)
        Sqlite::execute(orphan_, hash.c_str());
    Sqlite::execute(sessions_, currentRun, cutoff, safeRevision, overSize, limits_.days != 0, age);
    const auto deletedSessions = sqlite3_changes(database_);
    if (connections || deletedEvents || deletedSessions || !removed.empty())
        Sqlite::execute(database_,
            "UPDATE metadata SET revision=revision+1,observation_revision=revision+1 WHERE id=1");

    // A size target cannot justify discarding active connections or an unacknowledged upload backlog.
    Sqlite::execute(status_, timestampUs, connections, deletedEvents, liveBytes,
        overSize && !connections && !deletedEvents && !deletedSessions && removed.empty(),
        limits_.days, static_cast<int64_t>(limits_.bytes), limits_.replicationRequired);
    Sqlite::execute(database_, "COMMIT");
    if (forget)
        for (const auto& hash : removed)
            forget(hash);

    // Incremental vacuum bounds each maintenance pass; WAL readers may delay physical reclamation.
    if (connections || deletedEvents || deletedSessions || !removed.empty())
    {
        const auto vacuumed = sqlite3_exec(database_,
            ("PRAGMA incremental_vacuum(" + std::to_string(IncrementalVacuumPages) + ")").c_str(),
            nullptr, nullptr, nullptr);
        if (vacuumed != SQLITE_OK && vacuumed != SQLITE_BUSY)
            throw std::runtime_error(sqlite3_errmsg(database_));
    }
    sqlite3_wal_checkpoint_v2(database_, nullptr, SQLITE_CHECKPOINT_PASSIVE, nullptr, nullptr);
    return connections == RowDeleteBatchLimit || deletedEvents == RowDeleteBatchLimit ||
        removed.size() == SecondaryDeleteBatchLimit;
}
}

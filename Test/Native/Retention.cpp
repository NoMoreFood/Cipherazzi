#include "Storage.h"
#include "TestSupport.h"
#include "Crypto.h"
#include "JournalWriter.h"
#include "HttpSpyStore.h"
#include "../../Source/Shared/FileSecurity.h"
#include "Telemetry.h"
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <stdexcept>

namespace Cipherazzi::Tests
{
void retentionOwner(const std::filesystem::path& path)
{
    // Publish an unfinished connection, then let the parent terminate the process without cleanup.
    Counters counters;
    Storage storage(path, counters, "Retention owner", "disabled", {}, {.days=0, .bytes=0});
    Observation observation;
    observation.flowId = 1;
    observation.firstUs = observation.lastUs = nowUs() - 40 * 86400000000LL;
    observation.clientHello = observation.serverHello = true;
    observation.version = 0x0304;
    observation.cipher = 0x1301;
    observation.source.port = 40000;
    observation.destination.port = 443;
    storage.enqueue(std::move(observation), true);
    auto reader = openDb(path);
    while (!scalar(reader.get(), "SELECT count(*) FROM connections"))
    {
        storage.check();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    reader.reset();
    { std::ofstream ready(std::filesystem::path(path.wstring() + L".ready")); ready << storage.runId(); }
    for (;;)
        std::this_thread::sleep_for(std::chrono::seconds(1));
}

void storageRecoveryCoverage()
{
    const auto directory = std::filesystem::temp_directory_path() /
        ("cipherazzi-recovery-" + std::to_string(nowUs()));
    std::filesystem::create_directory(directory);

    // A stale heartbeat must not retire a live owner; process death must unblock both retention limits.
    for (const bool sizeLimit : {false, true})
    {
        const auto path = directory / (sizeLimit ? "size.db" : "age.db");
        wchar_t executable[32768]{};
        require(GetModuleFileNameW(nullptr, executable, 32768) != 0, "Could not locate the test executable");
        auto command = L"\"" + std::wstring(executable) + L"\" --retention-owner \"" + path.wstring() + L"\"";
        STARTUPINFOW startup{sizeof(startup)};
        PROCESS_INFORMATION child{};
        require(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
            nullptr, nullptr, &startup, &child), "Could not start the retention owner");
        CloseHandle(child.hThread);
        std::unique_ptr<void, void(*)(void*)> process(child.hProcess, [](void* handle)
        {
            TerminateProcess(handle, 1);
            WaitForSingleObject(handle, 5000);
            CloseHandle(handle);
        });
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!std::filesystem::exists(path.wstring() + L".ready") &&
            std::chrono::steady_clock::now() < deadline && WaitForSingleObject(process.get(), 0) == WAIT_TIMEOUT)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        require(std::filesystem::exists(path.wstring() + L".ready"), "The retention owner did not publish its row");
        auto connection = openDb(path);
        auto* database = connection.get();
        sqlite3_busy_timeout(database, 2000);
        require(sqlite3_exec(database, "UPDATE capture_sessions SET started_us=1,updated_us=2;"
            "INSERT INTO replication_consumers VALUES('offline','Offline',0,0)", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not prepare the abandoned session");
        Retention retention(database, {.days=sizeLimit ? 0U : 7U, .bytes=sizeLimit ? 1ULL : 0ULL});
        retention.maintain(nowUs(), "other-live-collector");
        require(scalar(database, "SELECT count(*) FROM capture_sessions WHERE stopped_us IS NULL") == 1 &&
            scalar(database, "SELECT count(*) FROM connections") == 1,
            "A stale heartbeat caused a live collector to be retired");
        require(TerminateProcess(process.get(), 1) && WaitForSingleObject(process.get(), 5000) == WAIT_OBJECT_0,
            "Could not terminate the retention owner");

        // Restarting capture repairs the session durably without bypassing outstanding upload protection.
        Counters counters;
        {
            Storage recovered(path, counters, "Recovery", "disabled", {}, {.days=0, .bytes=0});
            recovered.finish();
        }
        require(scalar(database, "SELECT count(*) FROM capture_sessions WHERE status='interrupted' "
            "AND stopped_us=updated_us AND change_revision>0") == 1,
            "A crashed session was not durably marked interrupted");
        retention.maintain(nowUs(), "other-live-collector");
        require(scalar(database, "SELECT count(*) FROM connections") == 1,
            "Crash recovery discarded an unacknowledged connection");
        require(sqlite3_exec(database, "UPDATE replication_consumers SET acknowledged_revision="
            "(SELECT revision FROM metadata)", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not acknowledge recovered history");
        retention.maintain(nowUs(), "other-live-collector");
        require(scalar(database, "SELECT count(*) FROM connections") == 0,
            "A crashed collector permanently protected completed history");
        require(scalar(database, "SELECT count(*) FROM pragma_foreign_key_check") == 0,
            "Crash recovery violated journal foreign keys");
    }

    // Cancellation must wake an importer blocked behind a saturated queue and a persistent database writer.
    const auto path = directory / "blocked.db";
    const auto reports = directory / "reports";
    std::filesystem::create_directory(reports);
    std::ifstream input(std::filesystem::path(CIPHERAZZI_FIXTURE_DIRECTORY) / "endpoint-pq.json");
    auto report = Json::parse(input);
    report["server_certificates_der"] = Json::array();
    report["client_certificates_der"] = Json::array();
    { std::ofstream output(reports / "endpoint.json"); output << report; }
    Counters counters;
    {
        Storage storage(path, counters, "Blocked endpoint importer", "disabled", {}, {.days=0, .bytes=0});
        auto blocker = openDb(path);
        auto* writer = blocker.get();
        sqlite3_busy_timeout(writer, 2000);
        require(sqlite3_exec(writer, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not lock the endpoint journal");
        for (int index = 0; index < 9500; ++index)
        {
            EndpointEvent event;
            event.id = std::to_string(index);
            event.timestampUs = nowUs();
            event.detail = "{}";
            storage.enqueue(std::move(event));
        }
        require(counters.telemetryLost > 0, "The endpoint queue was not saturated");
        Telemetry telemetry(storage, counters, false, {}, reports);
        std::this_thread::sleep_for(std::chrono::seconds(1));
        auto stopped = std::async(std::launch::async, [&] { telemetry.stop(); });
        const bool cancelled = stopped.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
        sqlite3_exec(writer, "ROLLBACK", nullptr, nullptr, nullptr);
        stopped.get();
        storage.finish();
        require(cancelled, "A blocked endpoint importer prevented shutdown cancellation");
    }
    std::filesystem::remove_all(directory);
}

void observationRevisionCoverage()
{
    const auto path = std::filesystem::temp_directory_path() /
        ("cipherazzi-revisions-" + std::to_string(nowUs()) + ".db");
    {
        Counters firstCounters, secondCounters;
        JournalWriter first(path, firstCounters, "First collector", "disabled", {.days=0, .bytes=0});
        JournalWriter second(path, secondCounters, "Second collector", "disabled", {.days=0, .bytes=0});
        const auto maintenance = openDb(path);
        sqlite3_busy_timeout(maintenance.get(), 2000);
        const auto reader = openDb(path);
        sqlite3_busy_timeout(reader.get(), 2000);

        // Observation stamps identify data-changing commits, while heartbeats advance only the global cursor.
        Observation old;
        old.flowId = 1;
        old.firstUs = old.lastUs = old.endedUs = nowUs() - 40 * 86400000000LL;
        old.clientHello = old.serverHello = true;
        old.version = 0x0304;
        old.cipher = 0x1301;
        old.source.port = 45000;
        old.destination.port = 443;
        old.sni = "revision-old.test";
        JournalBatch batch;
        batch.observations = {old};
        first.commit(batch, "running", false, {});
        const auto observed = scalar(maintenance.get(), "SELECT observation_revision FROM metadata");
        JournalBatch empty;
        second.commit(empty, "running", false, {});
        require(scalar(maintenance.get(), "SELECT revision FROM metadata") > observed &&
            scalar(maintenance.get(), "SELECT observation_revision FROM metadata") == observed,
            "Another collector's heartbeat invalidated observation views");
        auto live = old;
        live.firstUs = live.lastUs = nowUs();
        live.endedUs = 0;
        live.sni = "revision-live.test";
        batch.observations = {live};
        second.commit(batch, "running", false, {});
        const auto pinned = scalar(maintenance.get(), "SELECT observation_revision FROM metadata");
        require(pinned > observed &&
            scalar(maintenance.get(), "SELECT observation_revision<=revision FROM metadata") == 1,
            "Interleaved collectors stalled or inverted the observation cursor");

        // An active writer defers retention without consuming the timeout needed for the next batch.
        Retention retention(maintenance.get(), {.days=0, .bytes=1});
        Sqlite::execute(reader.get(), "BEGIN IMMEDIATE");
        const auto started = std::chrono::steady_clock::now();
        require(!retention.maintain(nowUs(), first.runId()) &&
            std::chrono::steady_clock::now() - started < std::chrono::seconds(1) &&
            scalar(maintenance.get(), "PRAGMA busy_timeout") == SqliteBusyTimeoutMs,
            "Retention waited for a busy journal or disabled the writer timeout");
        Sqlite::execute(reader.get(), "ROLLBACK");

        // Retention publishes a new stamp without changing a viewer's existing WAL snapshot.
        require(sqlite3_exec(reader.get(), "BEGIN; SELECT * FROM metadata", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not pin the revision reader snapshot");
        retention.maintain(nowUs(), first.runId());
        const auto cleaned = scalar(maintenance.get(), "SELECT observation_revision FROM metadata");
        require(cleaned > pinned && scalar(maintenance.get(), "SELECT count(*) FROM connections") == 1 &&
            scalar(maintenance.get(), "SELECT observation_revision=revision FROM metadata") == 1,
            "Retention failed to advance both cursors past an interleaved data commit");
        first.commit(empty, "running", false, {});
        require(scalar(reader.get(), "SELECT observation_revision FROM metadata") == pinned &&
            scalar(reader.get(), "SELECT count(*) FROM connections") == 2 &&
            scalar(maintenance.get(), "SELECT observation_revision FROM metadata") == cleaned &&
            scalar(maintenance.get(), "SELECT revision FROM metadata") > cleaned,
            "Retention or a later heartbeat mixed snapshot data and observation stamps");

        // New data must move beyond retention; idle maintenance and collector shutdown leave its stamp stable.
        ++live.lastUs;
        live.sni = "revision-update.test";
        batch.observations = {live};
        second.commit(batch, "running", false, {});
        const auto updated = scalar(maintenance.get(), "SELECT observation_revision FROM metadata");
        require(updated > cleaned &&
            sqlite3_exec(reader.get(), "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK &&
            scalar(reader.get(), "SELECT observation_revision FROM metadata") == updated &&
            scalar(reader.get(), "SELECT count(*) FROM connections WHERE sni='revision-update.test'") == 1,
            "A reader missed the data commit following retention");
        retention.maintain(nowUs(), first.runId());
        first.commit(empty, "stopped", true, {});
        second.commit(empty, "stopped", true, {});
        require(scalar(maintenance.get(), "SELECT observation_revision FROM metadata") == updated &&
            scalar(maintenance.get(), "SELECT observation_revision<revision FROM metadata") == 1 &&
            scalar(maintenance.get(), "SELECT max(change_revision)<=(SELECT revision FROM metadata) "
                "FROM connections") == 1,
            "Idle maintenance or shutdown rewrote the last observation cursor");
    }
    std::filesystem::remove(path);
}

// An endpoint read must not pin the WAL snapshot across commits by other journal writers.
void endpointWriterCoverage()
{
    const auto path = std::filesystem::temp_directory_path() /
        ("cipherazzi-endpoint-writers-" + std::to_string(nowUs()) + ".db");
    {
        Counters counters;
        JournalWriter writer(path, counters, "test", "test", {});
        JournalWriter other(path, counters, "concurrent", "test", {.days=0, .bytes=1});
        const auto reader = openDb(path);
        const auto at = nowUs() - MicrosecondsPerDay;
        Observation flow;
        flow.firstUs = flow.lastUs = flow.endedUs = at;
        flow.source = {{10,0,0,1}, 45000, 4};
        flow.destination = {{10,0,0,2}, 443, 4};
        flow.clientHello = flow.serverHello = true;
        flow.version = 772;
        flow.cipher = 4865;

        // Rows owned by other processes must not consume the candidate limit.
        JournalBatch batch, empty;
        for (uint32_t id = 1; id <= 40; ++id)
        {
            flow.flowId = id;
            flow.sourceOwner = {id, at - 10000};
            batch.observations.push_back(flow);
        }
        auto report = std::make_shared<EndpointReport>();
        report->partial = report->success = report->client = true;
        report->remote = flow.destination;
        report->processStartedUs = flow.sourceOwner.startedUs;
        report->startedUs = at;
        const auto cert = std::make_shared<Buffer>(Buffer{1, 2, 3});
        report->serverCertificates.push_back(cert);
        EndpointEvent event;
        event.id = "endpoint-writer";
        event.timestampUs = at;
        event.pid = flow.sourceOwner.pid;
        event.report = report;
        event.detail = Json{{"server_certificates", Json::array({sha256(*cert)})}}.dump();
        batch.events.push_back(event);
        writer.commit(batch, "running", false, {});
        require(scalar(reader.get(), "SELECT json_extract(detail_json,'$.matched_flow_id') FROM endpoint_events") == 40,
            "Unrelated owners crowded out a unique process lifetime");

        // A requested stop bounds this test even if the busy retry path regresses.
        std::stop_source stop;
        stop.request_stop();
        other.commit(empty, "running", false, {});
        flow.flowId = 41;
        batch.events.clear();
        batch.observations = {flow};
        writer.commit(batch, "running", false, stop.get_token());
        require(scalar(reader.get(), "SELECT count(*) FROM endpoint_events WHERE "
            "json_extract(detail_json,'$.matched_flow_id') IS NULL") == 1,
            "A late second match did not retract the previous endpoint association");
        other.maintain(true);
        require(scalar(reader.get(), "SELECT count(*) FROM certificates") == 0,
            "Test maintenance did not evict the old certificate");
        flow.flowId = 42;
        flow.crypto.serverCertificates.push_back(cert);
        batch.observations = {flow};
        writer.commit(batch, "stopped", true, stop.get_token());
        require(scalar(reader.get(), "SELECT count(*) FROM connection_certificates JOIN certificates USING(sha256)")
            == 1, "A cached certificate was not restored after concurrent retention");
    }
    std::filesystem::remove(path);
}

void httpStoreRecoveryCoverage()
{
    const auto directory = std::filesystem::temp_directory_path() /
        ("cipherazzi-http-retention-" + std::to_string(nowUs()));
    const auto path = directory / "capture.db";
    Counters counters;
    JournalWriter journal(":memory:", counters, "retention", "test", {});
    {
        HttpSpyStore store(path, journal, "test", 1, 0, {});
        HttpExchange old;
        old.flowId = 1;
        old.startedUs = old.endedUs = nowUs() - 2 * 86400000000LL;
        old.method = "GET";
        old.state = "complete";
        auto recent = old;
        recent.flowId = 2;
        recent.startedUs = recent.endedUs = nowUs();
        std::vector<HttpExchange> batch{old, recent};
        store.commit(batch, false);
        auto reader = openDb(path);
        auto* raw = reader.get();
        const auto revision = scalar(raw, "SELECT revision FROM store");

        store.maintain(true);
        require(scalar(raw, "SELECT count(*) FROM exchanges") == 2,
            "A recent replay lost its historical messages");
        Sqlite::execute(raw, "UPDATE sessions SET started_us=1");

        // A failed revision write must roll back the deletion, and leave the writer ready for another pass.
        require(sqlite3_exec(raw, "CREATE TRIGGER fail_revision BEFORE UPDATE ON store BEGIN "
            "SELECT RAISE(ABORT,'Simulated revision write failure'); END", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not arrange a decoded revision failure");
        bool failed = false;
        try { store.maintain(true); }
        catch (const std::runtime_error&) { failed = true; }
        require(failed && scalar(raw, "SELECT count(*) FROM exchanges") == 2 &&
            scalar(raw, "SELECT revision FROM store") == revision,
            "Failed decoded retention changed messages without publishing their revision");
        require(sqlite3_exec(raw, "DROP TRIGGER fail_revision; BEGIN; SELECT * FROM store",
            nullptr, nullptr, nullptr) == SQLITE_OK, "Could not pin decoded retention snapshot");
        store.maintain(true);
        require(scalar(raw, "SELECT count(*) FROM exchanges") == 2 &&
            scalar(raw, "SELECT revision FROM store") == revision,
            "Decoded retention changed a pinned reader snapshot");
        require(sqlite3_exec(raw, "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not release decoded retention snapshot");
        require(scalar(raw, "SELECT count(*) FROM exchanges WHERE flow_id=2") == 1 &&
            scalar(raw, "SELECT count(*) FROM exchanges") == 1 &&
            scalar(raw, "SELECT revision FROM store") == revision + 1,
            "Decoded retention did not publish the retained messages and revision together");
    }

    // Never move an in-use database or append the new journal's records to it.
    JournalWriter replacement(":memory:", counters, "other", "test", {});
    auto previous = openDb(path);
    const auto original = Sqlite::readText(Sqlite::prepare(previous.get(), "SELECT journal_id FROM store"));
    bool rejected = false;
    try { HttpSpyStore mismatched(path, replacement, "test", 0, 0, {}); }
    catch (const std::runtime_error&) { rejected = true; }
    require(rejected && scalar(previous.get(), "SELECT count(*) FROM sessions") == 1 &&
        scalar(previous.get(), "SELECT count(*) FROM exchanges") == 1,
        "A different journal displaced an active HTTP Spy store");

    // Reject an unsupported format even when the journal has changed.
    Sqlite::execute(previous.get(), ("PRAGMA user_version=" + std::to_string(HttpSpySchemaVersion - 1)).c_str());
    previous.reset();
    rejected = false;
    try { HttpSpyStore unsupported(path, replacement, "test", 0, 0, {}); }
    catch (const std::runtime_error& error)
    {
        rejected = std::string_view(error.what()).find("schema") != std::string_view::npos;
    }
    require(rejected && scalar(openDb(path).get(), "PRAGMA user_version") == HttpSpySchemaVersion - 1 &&
        scalar(openDb(path).get(), "SELECT count(*) FROM exchanges") == 1,
        "An unsupported HTTP Spy store was accepted or modified");
    Sqlite::execute(openDb(path).get(), ("PRAGMA user_version=" + std::to_string(HttpSpySchemaVersion)).c_str());

    // Preserve the old identity and messages, and reuse the replacement on subsequent activations.
    { HttpSpyStore recovered(path, replacement, "test", 0, 0, {}); }
    { HttpSpyStore reopened(path, replacement, "test", 0, 0, {}); }
    std::filesystem::path backup;
    for (const auto& entry : std::filesystem::directory_iterator(directory))
    {
        if (entry.path() == path)
            continue;
        require(backup.empty() && entry.path().extension() == L".bak", "Unexpected file after HTTP Spy recovery");
        backup = entry.path();
    }
    require(!backup.empty(), "HTTP Spy recovery lost the previous database");
    {
        const auto saved = openDb(backup, SQLITE_OPEN_READONLY);
        const auto current = openDb(path, SQLITE_OPEN_READONLY);
        const auto savedId = Sqlite::readText(Sqlite::prepare(saved.get(), "SELECT journal_id FROM store"));
        require(original && savedId == original &&
            scalar(saved.get(), "SELECT count(*) FROM exchanges WHERE flow_id=2") == 1 &&
            scalar(saved.get(), "SELECT count(*) FROM sessions") == 1,
            "HTTP Spy recovery changed the original journal or its messages");
        require(Sqlite::readText(Sqlite::prepare(current.get(), "SELECT journal_id FROM store")) != original &&
            scalar(current.get(), "SELECT count(*) FROM exchanges") == 0 &&
            Sqlite::readText(Sqlite::prepare(current.get(), "SELECT run_id FROM sessions")) == replacement.runId(),
            "HTTP Spy recovery mixed messages from different journals");
    }

    // Fresh private stores can reopen; protected file ACLs must not retain ordinary-user read grants.
    if (FileSecurity::administrator())
    {
        FileSecurity::requireAdministrativeOwner(path);
        FileSecurity::applyDacl(path, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)");
        HttpSpyStore reopened(path, replacement, "test", 0, 0, {});
        for (const auto& file : {path, backup, std::filesystem::path(path.wstring() + L"-wal"),
            std::filesystem::path(path.wstring() + L"-shm")})
        {
            FileSecurity::requireAdministrativeOwner(file);
            PACL acl = nullptr;
            PSECURITY_DESCRIPTOR raw = nullptr;
            require(GetNamedSecurityInfoW(file.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                nullptr, nullptr, &acl, nullptr, &raw) == ERROR_SUCCESS, "Read private store permissions");
            std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
            require(acl != nullptr, "Private storage has no access list");
            for (DWORD index = 0; index < acl->AceCount; ++index)
            {
                void* rawAce = nullptr;
                require(GetAce(acl, index, &rawAce), "Read private storage grant");
                const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
                require(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
                    (IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinBuiltinAdministratorsSid) ||
                        IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinLocalSystemSid)),
                    "Private storage retained an ordinary-user access grant");
            }
        }
    }
    else
        std::cout << "Private store permission checks require elevation; skipped.\n";
    std::filesystem::remove_all(directory);
}

void retentionCoverage()
{
    httpStoreRecoveryCoverage();
    endpointWriterCoverage();
    observationRevisionCoverage();
    const auto directory = std::filesystem::temp_directory_path() /
        ("cipherazzi-retention-" + std::to_string(nowUs()));
    std::filesystem::create_directory(directory);
    const auto path = directory / "capture.db";
    Counters counters;
    {
        Storage storage(path, counters, "retention test", "disabled");
        for (uint64_t id = 1; id <= 64; ++id)
        {
            Observation observation;
            observation.flowId = id;
            observation.firstUs = observation.lastUs = nowUs() - 40 * 86400000000LL;
            observation.endedUs = observation.lastUs;
            observation.clientHello = observation.serverHello = true;
            observation.version = 0x0304;
            observation.cipher = 0x1301;
            observation.source.port = static_cast<uint16_t>(40000 + id);
            observation.destination.port = 443;
            storage.enqueue(std::move(observation), true);
        }
        storage.finish();
    }
    {
        const auto database = openDb(path);
        auto execute = [&](const char* sql) { Sqlite::execute(database.get(), sql); };
        auto scalar = [&](const char* sql) { return Sqlite::scalar(database.get(), sql); };
        execute("PRAGMA foreign_keys=ON; UPDATE capture_sessions SET started_us=1,stopped_us=2;"
            "INSERT INTO replication_consumers VALUES('slow','Slow',0,0);"
            "INSERT INTO replication_consumers SELECT 'fast','Fast',revision,0 FROM metadata;");
        const auto revision = scalar("SELECT revision FROM metadata");
        Retention retention(database.get(), {.days=7, .bytes=0, .replicationRequired=true});
        retention.maintain(nowUs(), "current");
        require(scalar("SELECT count(*) FROM connections") == 64, "An outage discarded pending uploads");

        // One active session and one late update must survive the acknowledged history's deletion.
        execute("INSERT INTO capture_sessions(id,started_us,updated_us,source,process_status,status,computer_name)"
            " VALUES('active',1,1,'test','disabled','running','test');"
            "UPDATE connections SET run_id='active',ended_us=NULL WHERE flow_id=1;"
            "UPDATE metadata SET revision=revision+1;"
            "UPDATE connections SET change_revision=(SELECT revision FROM metadata) WHERE flow_id=2;"
            "UPDATE replication_consumers SET acknowledged_revision=(SELECT revision-1 FROM metadata);"
            "INSERT INTO certificates VALUES('public','{}',x'01',0);"
            "INSERT INTO connection_certificates SELECT run_id,flow_id,'server',0,'public',0"
            " FROM connections WHERE flow_id=3;");
        auto reader = openDb(path);
        require(sqlite3_exec(reader.get(), "BEGIN; SELECT * FROM connections", nullptr, nullptr, nullptr) == SQLITE_OK,
            "Could not start a concurrent viewer snapshot");
        bool forgotten = false;
        retention.maintain(nowUs(), "active", [&](const std::string& hash) { forgotten |= hash == "public"; });
        require(scalar("SELECT count(*) FROM connections") == 2, "Acknowledged completed metadata was not pruned");
        require(scalar("SELECT count(*) FROM connection_certificates") == 0 &&
            scalar("SELECT count(*) FROM certificates") == 0 && forgotten, "Retention left dangling certificate state");
        require(scalar("SELECT observation_revision FROM metadata") > revision,
            "Cleanup did not invalidate observation views");
        sqlite3_stmt* snapshot = nullptr;
        sqlite3_prepare_v2(reader.get(), "SELECT count(*) FROM connections", -1, &snapshot, nullptr);
        require(sqlite3_step(snapshot) == SQLITE_ROW && sqlite3_column_int(snapshot, 0) == 64,
            "Cleanup invalidated a concurrent viewer snapshot");
        sqlite3_finalize(snapshot);
        sqlite3_exec(reader.get(), "COMMIT", nullptr, nullptr, nullptr);
        reader.reset();
        execute("UPDATE replication_consumers SET acknowledged_revision=(SELECT revision FROM metadata)");
        retention.maintain(nowUs(), "active");
        require(scalar("SELECT count(*) FROM connections") == 1, "Late updates were not pruned after upload");
        require(scalar("SELECT count(*) FROM pragma_foreign_key_check") == 0,
            "Retention violated journal foreign keys");
        Retention size(database.get(), {.days=0, .bytes=1, .replicationRequired=true});
        size.maintain(nowUs(), "active");
        require(scalar("SELECT blocked FROM retention_state") == 1 &&
            scalar("SELECT count(*) FROM connections") == 1, "The size target discarded an active connection");
        execute("DELETE FROM replication_consumers");
        size.maintain(nowUs(), "active");
        require(scalar("SELECT count(*) FROM connections") == 1, "Required replication without a relay lost data");

        // A long connection's old hello does not make a recent close eligible for cleanup.
        const auto closed = "UPDATE connections SET ended_us=" + std::to_string(nowUs()) + " WHERE flow_id=1";
        execute(closed.c_str());
        Retention recent(database.get(), {.days=7, .bytes=0});
        recent.maintain(nowUs(), "active");
        require(scalar("SELECT count(*) FROM connections") == 1, "Retention pruned a recently closed connection");
        execute("CREATE TEMP TABLE replay AS SELECT * FROM connections;"
            "UPDATE connections SET ended_us=2 WHERE flow_id=1");
        recent.maintain(nowUs(), "active");
        require(scalar("SELECT count(*) FROM connections") == 0, "Aged completed connections were not pruned");

        // An imported capture and its endpoint reports can both run ahead of the local clock.
        execute("INSERT INTO connections SELECT * FROM replay;"
            "UPDATE connections SET last_us=253402300799999999,ended_us=253402300799999999;"
            "INSERT INTO endpoint_events VALUES('future','active',253402300799999999,'JFR','handshake','',"
            "0,'',443,'TLS 1.3','','','{}',1)");
        Retention oversized(database.get(), {.days=0, .bytes=1});
        oversized.maintain(nowUs(), "active");
        require(scalar("SELECT count(*) FROM endpoint_events") == 1 &&
            scalar("SELECT count(*) FROM connections") == 1, "Size cleanup ignored the quiet period");
        execute("UPDATE capture_sessions SET stopped_us=1 WHERE id='active'");
        recent.maintain(nowUs(), "current");
        require(scalar("SELECT count(*) FROM endpoint_events") == 1 &&
            scalar("SELECT count(*) FROM connections") == 1, "Age cleanup discarded future activity");
        oversized.maintain(nowUs(), "current");
        require(scalar("SELECT count(*) FROM connections") == 0 &&
            scalar("SELECT count(*) FROM endpoint_events") == 0 &&
            scalar("SELECT count(*) FROM capture_sessions") == 0, "A completed replay escaped size retention");
    }
    std::filesystem::remove_all(directory);
}
}

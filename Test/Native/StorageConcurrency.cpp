#include "Capture.h"
#include "TestSupport.h"
#include "Crypto.h"
#include "PacketQueue.h"
#include "Loopback.h"
#include "Processes.h"
#include "Storage.h"
#include "Telemetry.h"
#include <fstream>
#define SECURITY_WIN32
#include <security.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <future>
#include <iostream>
#include <numeric>
#include <random>
#include <stdexcept>
#include <tuple>

namespace Cipherazzi::Tests
{
void storageConcurrencyAndFailure()
{
    const auto directory = std::filesystem::temp_directory_path() /
        (L"Cipherazzi-tests-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    std::filesystem::create_directory(directory);
    const auto path = directory / L"metadata-\u03b4.db";
    Counters counters;

    // Hold the writer while live and replay producers replace queued HTTP bodies near the byte limit.
    const auto httpPath = directory / L"HttpSpy" / L"bounded.db";
    {
        const std::unique_ptr<void, decltype(&CloseHandle)> entered(CreateEventW(nullptr, TRUE, FALSE, nullptr),
            CloseHandle), released(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
        Counters bounded;
        Storage storage(directory / L"bounded.db", bounded, "HTTP queue", "disabled", {}, {}, false, [&]
        {
            SetEvent(entered.get());
            WaitForSingleObject(released.get(), 10000);
            return std::vector<OwnerChange>{};
        }, {.path = httpPath});
        require(WaitForSingleObject(entered.get(), 2000) == WAIT_OBJECT_0, "HTTP queue writer did not start");
        auto exchange = [](uint64_t id, size_t mebibytes)
        {
            HttpExchange row;
            row.flowId = id;
            row.startedUs = row.endedUs = nowUs();
            row.method = "GET";
            row.target = "/queued";
            row.state = "complete";
            row.responseBody.resize(mebibytes * 1024 * 1024, 'x');
            row.responseBytes = row.responseBody.size();
            return row;
        };
        storage.enqueue(exchange(1, 20));
        storage.enqueue(exchange(2, 40));
        storage.enqueue(exchange(1, 30));
        require(bounded.storageLost == 1, "A growing HTTP replacement exceeded the queue byte limit");
        auto waiting = std::async(std::launch::async, [&] { storage.enqueue(exchange(1, 25), true); });
        const bool blocked = waiting.wait_for(std::chrono::milliseconds(150)) == std::future_status::timeout;
        storage.enqueue(exchange(2, 30));
        const bool resumed = waiting.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        auto oversized = std::async(std::launch::async, [&] { storage.enqueue(exchange(3, 64), true); });
        const bool rejected = oversized.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        SetEvent(released.get());
        storage.finish();
        waiting.get();
        oversized.get();
        require(blocked && resumed, "A replay replacement did not wait for capacity or wake after a shrink");
        require(rejected && bounded.storageLost == 2, "An oversized HTTP exchange waited for impossible capacity");
    }
    auto http = openDb(httpPath, SQLITE_OPEN_READONLY);
    const auto stored = scalar(http.get(), "SELECT count(*) FROM exchanges WHERE (flow_id=1 AND "
        "length(response_body)=26214400) OR (flow_id=2 AND length(response_body)=31457280)");
    const auto total = scalar(http.get(), "SELECT count(*) FROM exchanges");
    http.reset();
    require(stored == 2 && total == 2, "Accepted HTTP replacements were lost or rejected bodies were persisted");
    std::filesystem::remove_all(httpPath.parent_path());

    // A blocked sidecar must leave normal journal writes working and allow a later activation in the same run.
    {
        const auto live = directory / L"live.db";
        const auto sidecar = directory / L"HttpSpy" / live.filename();
        Storage storage(live, counters, "live", "disabled");
        std::ofstream(sidecar.parent_path()) << "blocked";
        bool rejected = false;
        try { storage.openHttp({.path=sidecar}, "proxy"); }
        catch (const std::exception&) { rejected = true; }
        require(rejected, "HTTP Spy accepted an invalid store directory");
        std::filesystem::remove(sidecar.parent_path());

        // Another capture left its private store at this path before live activation.
        {
            Storage earlier(":memory:", counters, "previous", "disabled", {}, {}, false, {}, {.path=sidecar});
            earlier.enqueue(HttpExchange{.flowId=1, .startedUs=nowUs(), .method="GET", .target="/previous"});
            earlier.finish();
        }
        storage.enqueue(EndpointEvent{.id="during", .provider="test", .kind="event", .detail="{}",
            .timestampUs=nowUs()});
        storage.openHttp({.path=sidecar}, "proxy");
        storage.enqueue(HttpExchange{.flowId=1, .startedUs=nowUs(), .method="GET", .target="/first"});
        storage.openHttp({.path=sidecar}, "proxy");
        storage.enqueue(HttpExchange{.flowId=2, .startedUs=nowUs(), .method="GET", .target="/second"});
        storage.finish();
        const auto journal = openDb(live, SQLITE_OPEN_READONLY);
        const auto messages = openDb(sidecar, SQLITE_OPEN_READONLY);
        require(scalar(journal.get(), "SELECT count(*) FROM endpoint_events WHERE id='during'") == 1 &&
            scalar(journal.get(), "SELECT count(*) FROM capture_sessions WHERE status='stopped'") == 1 &&
            Sqlite::readText(Sqlite::prepare(messages.get(), "SELECT journal_id FROM store")) ==
                Sqlite::readText(Sqlite::prepare(journal.get(), "SELECT database_id FROM metadata")) &&
            scalar(messages.get(), "SELECT count(*) FROM exchanges") == 2 &&
            scalar(messages.get(), "SELECT count(*) FROM sessions") == 1,
            "Retrying HTTP Spy interrupted collection or lost queued messages");
    }
    std::filesystem::remove_all(httpPath.parent_path());

    {
        Storage storage(path, counters, "test", "disabled");
        const auto reader = openDb(path, SQLITE_OPEN_READONLY);
        require(scalar(reader.get(), "PRAGMA application_id") == 0x435A5A49, "Database identity is incorrect");
        sqlite3_exec(reader.get(), "BEGIN", nullptr, nullptr, nullptr);
        require(scalar(reader.get(), "SELECT count(*) FROM connections") == 0, "Database should start empty");
        Engine engine(counters, [&](Observation row) { storage.enqueue(std::move(row)); });
        engine.tcp(packet(record(hello(true)), 100), 1000000);
        engine.tcp(packet(record(hello(false)), 200, false), 1000010);
        engine.expire(1000020, true);
        storage.finish();
        require(scalar(reader.get(), "SELECT count(*) FROM connections") == 0,
            "WAL reader snapshot changed during a write");
        sqlite3_exec(reader.get(), "COMMIT", nullptr, nullptr, nullptr);
        require(scalar(reader.get(), "SELECT count(*) FROM connections") == 1,
            "Handshake updates created duplicate rows");
        require(scalar(reader.get(), "SELECT tls_version FROM connections") == 0x0304,
            "Selected version was not persisted");
        require(scalar(reader.get(), "SELECT count(*) FROM connections WHERE source_pid IS NULL") == 1,
            "Unavailable process ID should be NULL");
        require(scalar(reader.get(), "SELECT count(*) FROM connections WHERE source_account='' "
            "AND source_account_sid='' AND destination_account='' AND destination_account_sid=''") == 1,
            "An unattributed packet was assigned an account");
        require(scalar(reader.get(), "SELECT count(*) FROM capture_sessions WHERE length(computer_name)>0") == 1,
            "The collector computer was not persisted");
        require(scalar(reader.get(), "SELECT count(*) FROM capture_sessions WHERE stopped_us IS NOT NULL") == 1,
            "Final capture health was not persisted");
    }
    {
        Storage storage(path, counters, "second import", "disabled");
        storage.finish();
    }

    // Slow attribution must not delay streaming hellos or overwrite a later server selection.
    const auto streamingPath = directory / L"streaming.db";
    {
        const auto started = std::chrono::steady_clock::now();
        Storage storage(streamingPath, counters, "streaming", "delayed", [&](Observation& row)
        {
            if (std::chrono::steady_clock::now() - started > std::chrono::milliseconds(500))
            {
                row.sourceOwner.pid = 1234;
                row.sourceOwner.name = "svchost.exe";
                row.sourceOwner.serviceName = "Test Client \u0394";
                row.sourceOwner.evidence = "test";
                row.sourceOwner.account = "late-\u0394";
                row.sourceOwner.accountDomain = "LAB";
                row.sourceOwner.accountSid = "S-1-5-21-1-2-3-1001";
                row.destinationOwner.pid = 4321;
                row.destinationOwner.name = "svchost.exe";
                row.destinationOwner.serviceName = "Test Server";
                row.destinationOwner.account = "SYSTEM";
                row.destinationOwner.accountDomain = "NT AUTHORITY";
                row.destinationOwner.accountSid = "S-1-5-18";
            }
        });
        const auto reader = openDb(streamingPath, SQLITE_OPEN_READONLY);
        sqlite3_busy_timeout(reader.get(), 1000);
        Engine engine(counters, [&](Observation row) { storage.enqueue(std::move(row)); });
        engine.tcp(packet(record(hello(true)), 100), 1000000);
        while (!scalar(reader.get(), "SELECT count(*) FROM connections") &&
            std::chrono::steady_clock::now() - started < std::chrono::milliseconds(700))
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        require(scalar(reader.get(), "SELECT count(*) FROM connections") == 1,
            "Process enrichment delayed the live client hello");
        require(!scalar(reader.get(), "SELECT count(*) FROM connections WHERE tls_version IS NOT NULL"),
            "A client offer was reported as a server selection");
        const auto revision = scalar(reader.get(), "SELECT revision FROM metadata");
        engine.tcp(packet(record(hello(false)), 200, false), 1000010);
        while (!scalar(reader.get(), "SELECT count(*) FROM connections WHERE source_pid=1234") &&
            std::chrono::steady_clock::now() - started < std::chrono::seconds(3))
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        require(scalar(reader.get(), "SELECT count(*) FROM connections WHERE source_pid=1234 AND tls_version=772") == 1,
            "Delayed ownership lost the server hello or failed to arrive");
        require(scalar(reader.get(), "SELECT change_revision FROM connections") > revision,
            "Late ownership did not advance the streaming cursor");
        require(scalar(reader.get(), "SELECT count(*) FROM connections WHERE source_account='late-\u0394' "
            "AND source_account_domain='LAB' AND source_account_sid='S-1-5-21-1-2-3-1001' "
            "AND destination_account='SYSTEM' AND destination_account_domain='NT AUTHORITY' "
            "AND destination_account_sid='S-1-5-18'") == 1, "Late process accounts were not persisted");
        require(scalar(reader.get(), "SELECT count(*) FROM connections WHERE source_process='svchost.exe' "
            "AND source_service_name='Test Client \u0394' AND destination_process='svchost.exe' "
            "AND destination_service_name='Test Server'") == 1, "Late service names were not persisted");
        const auto observationRevision = scalar(reader.get(), "SELECT observation_revision FROM metadata");
        const auto ownerRevision = scalar(reader.get(), "SELECT change_revision FROM connections");
        storage.finish();
        require(scalar(reader.get(), "SELECT change_revision FROM connections") == ownerRevision,
            "An unchanged ownership refinement rewrote the observation");
        require(scalar(reader.get(), "SELECT observation_revision FROM metadata") == observationRevision &&
            scalar(reader.get(), "SELECT revision FROM metadata") > observationRevision,
            "A final heartbeat invalidated observation views or failed to advance replication");
    }

    // A short database stall must preserve a diagnostic burst without blocking the capture producer.
    const auto endpointPath = directory / L"endpoint-burst.db";
    {
        Counters endpointCounters;
        Storage storage(endpointPath, endpointCounters, "endpoint burst", "disabled");
        const auto writer = openDb(endpointPath, SQLITE_OPEN_READWRITE);
        sqlite3_busy_timeout(writer.get(), 1000);
        require(sqlite3_exec(writer.get(), "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK,
            "The burst test could not hold the database writer");
        for (int index = 0; index < 3000; ++index)
        {
            EndpointEvent event;
            event.id = std::to_string(index);
            event.provider = "burst";
            event.detail = R"({"message":")" + std::string(512, 'x') + R"("})";
            storage.enqueue(std::move(event));
        }
        sqlite3_exec(writer.get(), "COMMIT", nullptr, nullptr, nullptr);
        storage.finish();
        require(endpointCounters.telemetryLost == 0 &&
            scalar(writer.get(), "SELECT count(*) FROM endpoint_events") == 3000,
            "A short writer stall dropped endpoint events from a bounded burst");
    }

    // Oversized diagnostic bursts still stop at the memory budget and report every rejected event.
    {
        Counters endpointCounters;
        const auto boundedPath = directory / L"endpoint-bounded.db";
        Storage storage(boundedPath, endpointCounters, "endpoint limits", "disabled");
        const auto writer = openDb(boundedPath, SQLITE_OPEN_READWRITE);
        sqlite3_busy_timeout(writer.get(), 1000);
        require(sqlite3_exec(writer.get(), "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK,
            "The limit test could not hold the database writer");
        for (int index = 0; index < 2048; ++index)
        {
            EndpointEvent event;
            event.id = std::to_string(index);
            event.detail.assign(60000, 'x');
            event.detail.replace(0, 12, R"({"message":")");
            event.detail.replace(59998, 2, R"("})");
            storage.enqueue(std::move(event));
        }
        sqlite3_exec(writer.get(), "COMMIT", nullptr, nullptr, nullptr);
        storage.finish();
        require(endpointCounters.telemetryLost > 0 && endpointCounters.telemetryLost +
            scalar(writer.get(), "SELECT count(*) FROM endpoint_events") == 2048,
            "The endpoint memory limit lost its accounting or accepted an unbounded burst");
    }

    // A writer stall longer than the busy timeout keeps its batch and commits once the journal is free.
    {
        Counters stallCounters;
        const auto stallPath = directory / L"long-stall.db";
        Storage storage(stallPath, stallCounters, "long stall", "disabled");
        const auto blocker = openDb(stallPath, SQLITE_OPEN_READWRITE);
        sqlite3_busy_timeout(blocker.get(), 1000);
        require(sqlite3_exec(blocker.get(), "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK,
            "The long stall could not hold the database writer");
        Engine engine(stallCounters, [&](Observation row) { storage.enqueue(std::move(row)); });
        engine.tcp(packet(record(hello(true)), 100), 1000000);
        engine.tcp(packet(record(hello(false)), 200, false), 1000010);
        engine.expire(1000020, true);
        std::this_thread::sleep_for(std::chrono::milliseconds(6000));
        storage.check();
        sqlite3_exec(blocker.get(), "COMMIT", nullptr, nullptr, nullptr);
        storage.finish();
        require(scalar(blocker.get(), "SELECT count(*) FROM connections") == 1 && stallCounters.storageLost == 0,
            "A writer stall beyond the busy timeout ended the session or lost its batch");
    }

    // At shutdown a persistent writer lock must fail promptly, roll back its batch, and permit a clean restart.
    const auto stalledPath = directory / L"stalled.db";
    {
        Counters stalledCounters;
        Storage storage(stalledPath, stalledCounters, "persistent lock", "disabled");
        const auto blocker = openDb(stalledPath, SQLITE_OPEN_READWRITE);
        sqlite3_busy_timeout(blocker.get(), 1000);
        require(sqlite3_exec(blocker.get(), "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK,
            "The persistent lock could not be acquired");
        Engine engine(stalledCounters, [&](Observation row) { storage.enqueue(std::move(row)); });
        engine.tcp(packet(record(hello(true)), 100), 1000000);
        engine.tcp(packet(record(hello(false)), 200, false), 1000010);
        engine.expire(1000020, true);
        const auto started = std::chrono::steady_clock::now();
        bool failed = false;
        try { storage.finish(); }
        catch (const std::exception&) { failed = true; }
        const auto shutdownMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started).count();
        std::cout << "Persistent writer shutdown: " << shutdownMs << " ms; failed=" << failed << '\n';
        require(failed && shutdownMs < 5000,
            "A persistent writer lock did not terminate with an error");
        sqlite3_exec(blocker.get(), "ROLLBACK", nullptr, nullptr, nullptr);
        require(scalar(blocker.get(), "SELECT count(*) FROM connections") == 0 &&
            scalar(blocker.get(), "SELECT count(*) FROM pragma_integrity_check WHERE integrity_check<>'ok'") == 0,
            "Writer failure committed an incomplete batch or corrupted the database");
        {
            Storage recovered(stalledPath, stalledCounters, "writer restart", "disabled");
            Engine restarted(stalledCounters, [&](Observation row) { recovered.enqueue(std::move(row)); });
            restarted.tcp(packet(record(hello(true)), 100), 2000000);
            restarted.tcp(packet(record(hello(false)), 200, false), 2000010);
            restarted.expire(2000020, true);
            recovered.finish();
        }
        require(scalar(blocker.get(), "SELECT count(*) FROM connections") == 1,
            "Writer failure prevented a later collector from using the journal");
    }

    // An unrelated SQLite file must never be initialized as a collector database.
    const auto unrelated = directory / L"unrelated.db";
    {
        const auto other = openDb(unrelated);
        Sqlite::execute(other.get(), "CREATE TABLE keep_me(value INTEGER); INSERT INTO keep_me VALUES(42)");
    }
    bool rejected = false;
    try { Storage storage(unrelated, counters, "test", "disabled"); }
    catch (const std::exception&) { rejected = true; }
    require(rejected, "Unrelated database was accepted");
    {
        const auto other = openDb(unrelated);
        require(scalar(other.get(), "SELECT value FROM keep_me") == 42, "Unrelated database was modified");
    }
    for (const auto& entry : std::filesystem::directory_iterator(directory))
        std::filesystem::remove(entry.path());
    std::filesystem::remove(directory);
}

void captureQueueConcurrency()
{
    // Burst packets wrap both rings while a slower consumer checks every byte and the original ordering.
    PacketQueue queue(64, 32768);
    constexpr int64_t count = 20000;
    auto packetSize = [](int64_t index)
    {
        // Alternate ACK bursts that fill the slot ring with payloads that exhaust the byte ring first.
        return index % 512 < 256 ? size_t{54} :
            static_cast<size_t>(54 + index * 7919 % (PacketMonitorCaptureLimit - 53));
    };
    std::atomic<bool> cancel{};
    std::atomic<size_t> full{};
    std::jthread producer([&]
    {
        Buffer bytes(PacketMonitorCaptureLimit);
        for (int64_t index = 0; index < count && !cancel; ++index)
        {
            const auto length = packetSize(index);
            std::fill_n(bytes.begin(), length, static_cast<uint8_t>(index));
            while (!cancel && !queue.push(Bytes(bytes).first(length), PacketKind::Ethernet, index))
            {
                ++full;
                std::this_thread::yield();
            }
        }
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    try
    {
        for (int64_t index = 0; index < count; ++index)
        {
            const auto packet = queue.take(std::chrono::seconds(5));
            require(packet && packet->timestamp == index && packet->kind == PacketKind::Ethernet &&
                packet->bytes.size() == packetSize(index),
                "Packet queue lost ordering, length, or metadata");
            require(std::ranges::all_of(packet->bytes, [index](uint8_t value)
            {
                return value == static_cast<uint8_t>(index);
            }), "Packet queue reused bytes before consumption");
            queue.release();
        }
        require(full != 0, "Packet queue test did not exercise backpressure");

        // A producer can publish and stop between a consumer timeout and its shutdown check.
        require(!queue.take(std::chrono::milliseconds(1)), "Unexpected packet before shutdown");
        const Buffer last{1, 2, 3};
        require(queue.push(last, PacketKind::Ip, count), "Final packet could not be queued");
        queue.finish();
        require(!queue.drained(), "A timeout hid the last packet at shutdown");
        const auto packet = queue.take(std::chrono::seconds(1));
        require(packet && packet->timestamp == count && std::ranges::equal(packet->bytes, last),
            "Shutdown lost the last packet");
        queue.release();
        require(!queue.take(std::chrono::seconds(1)) && queue.drained(), "Shutdown did not drain the queue");
    }
    catch (...)
    {
        cancel = true;
        throw;
    }
}

}

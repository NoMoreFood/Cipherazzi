#pragma once

#include "Model.h"
#include "HttpSpy.h"
#include "Retention.h"
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <filesystem>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <stop_token>
#include <thread>
#include <unordered_map>

namespace Cipherazzi
{
class JournalWriter;
class HttpSpyStore;
struct JournalBatch;

// Where decoded HTTP messages are written; an empty path leaves them undecoded.
struct HttpSpyStorage
{
    std::filesystem::path path;
    HttpSpyStatistics statistics;
    int days{static_cast<int>(DefaultHttpSpyDays)};
    uint64_t bytes{DefaultHttpSpyBytes};
};

class Storage
{
public:
    using Enricher = std::function<void(Observation&)>;
    using OwnerChanges = std::function<std::vector<OwnerChange>()>;
    Storage(const std::filesystem::path& path, Counters& counters, const std::string& source,
        const std::string& processStatus, Enricher enricher = {}, RetentionLimits retention = {},
        bool refineProcesses = true, OwnerChanges ownerChanges = {}, HttpSpyStorage httpSpy = {});
    ~Storage();
    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;
    void enqueue(Observation observation, bool waitForCapacity = false);
    void enqueue(EndpointEvent event, bool waitForCapacity = false, std::stop_token cancellation = {});
    void enqueue(HttpExchange exchange, bool waitForCapacity = false);
    void openHttp(HttpSpyStorage options, std::string source);
    void check();
    void finish(std::string status = "stopped");
    const std::string& runId() const;

private:
    enum class State { Accepting, Draining, Stopped, Failed };
    JournalBatch take(bool& drained, std::vector<HttpExchange>& exchanges, bool refineProcesses);
    void work(Enricher enricher, bool refineProcesses, const OwnerChanges& ownerChanges);
    Counters& counters_;
    std::unique_ptr<JournalWriter> journal_;
    std::unique_ptr<HttpSpyStore> httpStore_;
    std::packaged_task<void()> openHttp_;
    std::mutex mutex_, finishMutex_;
    std::condition_variable_any changed_;
    struct QueuedObservation
    {
        Observation observation;
        size_t bytes{};
    };
    std::deque<QueuedObservation> queue_;
    std::deque<EndpointEvent> events_;
    struct QueuedExchange
    {
        HttpExchange exchange;
        std::chrono::steady_clock::time_point ready;
    };
    std::deque<QueuedExchange> exchanges_;
    std::map<std::pair<uint64_t, uint32_t>, HttpExchange*> exchangeIndex_;
    size_t queueBytes_{}, eventBytes_{}, exchangeBytes_{};
    // deque references remain stable until take removes the observation and its index entry under the same lock.
    std::unordered_map<uint64_t, QueuedObservation*> pending_;
    std::exception_ptr error_;
    std::string finalStatus_{"stopped"};
    State state_{State::Accepting};
    std::stop_source draining_;
    std::thread thread_;
};
}

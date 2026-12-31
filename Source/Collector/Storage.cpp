#include "Storage.h"
#include "HttpSpyStore.h"
#include "JournalWriter.h"
#include <algorithm>

namespace Cipherazzi
{
static constexpr size_t StorageQueueLimit = 8192;
static constexpr size_t StorageQueueWaitBytes = 60 * 1024 * 1024;
static constexpr size_t StorageQueueMaxBytes = 64 * 1024 * 1024;
static constexpr size_t EventQueueMaxBytes = 16 * 1024 * 1024;
static constexpr size_t MaximumEventFieldLength = 4096;
static constexpr size_t MaximumEventDetailLength = 65536;
static constexpr size_t ObservationBatchLimit = 256;
static constexpr size_t EventBatchLimit = 128;
static constexpr size_t OwnerRefinementAttempts = 3;
static constexpr auto OwnerRefinementInitialDelay = std::chrono::milliseconds(1500);
static constexpr auto OwnerRefinementRetryDelay = std::chrono::seconds(1);
static constexpr auto WorkerWaitInterval = std::chrono::milliseconds(100);
static constexpr auto BatchCoalesceWait = std::chrono::milliseconds(10);

// UDP and QUIC require a live binding. TCP has buffered socket events.
static bool needsLiveBinding(const Observation& observation)
{
    return !observation.lifecycleOnly && (observation.udp || observation.quic);
}

// Delayed attribution is worker-local and never holds the producer queue lock or a database transaction.
class ProcessEnrichment
{
public:
    ProcessEnrichment(Storage::Enricher enricher, bool refine, Counters& counters) :
        enricher_(std::move(enricher)), refineProcesses_(refine), counters_(counters) {}
    bool apply(JournalBatch& batch, std::vector<HttpExchange>& exchanges, bool drained, size_t ownerLimit);
    void refine(Observation& observation) { if (enricher_) enricher_(observation); }

private:
    struct Pending
    {
        Observation observation;
        std::chrono::steady_clock::time_point ready;
        uint8_t attempts{};
        std::optional<uint32_t> httpSequence;
    };
    Storage::Enricher enricher_;
    bool refineProcesses_;
    Counters& counters_;
    std::deque<Pending> pending_;
};

bool ProcessEnrichment::apply(JournalBatch& batch, std::vector<HttpExchange>& exchanges,
    bool drained, size_t ownerLimit)
{
    // Publish hellos immediately; delayed ETW attribution only updates ownership columns.
    if (enricher_)
    {
        // Keep only ownership metadata while delayed lifetime events refine already-published HTTP bodies.
        for (auto& exchange : exchanges)
        {
            Observation owners;
            owners.flowId = exchange.flowId;
            owners.source = exchange.client;
            owners.destination = exchange.server;
            owners.firstUs = exchange.flowStartedUs;
            owners.lastUs = exchange.startedUs;
            owners.quic = exchange.transport == "QUIC";
            owners.udp = owners.quic || exchange.transport == "UDP";
            owners.sourceOwner = exchange.clientOwner;
            owners.destinationOwner = exchange.serverOwner;
            enricher_(owners);

            // An owner that the exchange already carries survives a lookup that finds no evidence.
            if (owners.sourceOwner.pid || owners.sourceOwner.ambiguous || !exchange.clientOwner.pid)
                exchange.clientOwner = owners.sourceOwner;
            if (owners.destinationOwner.pid || owners.destinationOwner.ambiguous || !exchange.serverOwner.pid)
                exchange.serverOwner = owners.destinationOwner;
            if (!refineProcesses_ || drained)
                continue;
            if (pending_.size() < StorageQueueLimit)
                pending_.push_back({std::move(owners),
                    std::chrono::steady_clock::now() + OwnerRefinementRetryDelay, 1, exchange.sequence});
            else
                ++counters_.processEventsLost;
        }
        for (auto& observation : batch.observations)
        {
            if (observation.lifecycleOnly)
                continue;
            enricher_(observation);
            if (!refineProcesses_ || !observation.hasSocket())
                continue;
            if (pending_.size() < StorageQueueLimit)
            {
                Observation refinement;
                refinement.flowId = observation.flowId;
                refinement.firstUs = observation.firstUs;
                refinement.lastUs = observation.lastUs;
                refinement.ownershipUntilUs = observation.ownershipUntilUs;
                refinement.quic = observation.quic;
                refinement.udp = observation.udp;
                refinement.source = observation.source;
                refinement.destination = observation.destination;
                pending_.push_back({std::move(refinement),
                    std::chrono::steady_clock::now() + OwnerRefinementInitialDelay});
            }
            else
                ++counters_.processEventsLost;
        }
        for (size_t refined = 0; !pending_.empty() && refined < ownerLimit &&
            (drained || pending_.front().ready <= std::chrono::steady_clock::now()); ++refined)
        {
            auto pending = std::move(pending_.front());
            pending_.pop_front();
            if (pending.httpSequence)
            {
                const auto previous = std::pair{pending.observation.sourceOwner, pending.observation.destinationOwner};
                enricher_(pending.observation);
                if (previous != std::pair{pending.observation.sourceOwner, pending.observation.destinationOwner})
                    exchanges.push_back({.flowId=pending.observation.flowId, .sequence=*pending.httpSequence,
                        .ownersOnly=true, .clientOwner=pending.observation.sourceOwner,
                        .serverOwner=pending.observation.destinationOwner});
            }
            else
            {
                enricher_(pending.observation);
                batch.owners.push_back(pending.observation);
            }

            // Later closes and process events can revoke even a successful initial attribution.
            if (!drained && pending.attempts < OwnerRefinementAttempts)
            {
                pending.ready = std::chrono::steady_clock::now() + OwnerRefinementRetryDelay;
                ++pending.attempts;
                pending_.push_back(std::move(pending));
            }
        }
    }
    return drained && pending_.empty();
}

Storage::Storage(const std::filesystem::path& path, Counters& counters, const std::string& source,
    const std::string& processStatus, Enricher enricher, RetentionLimits retention, bool refineProcesses,
    OwnerChanges ownerChanges, HttpSpyStorage httpSpy) :
    counters_(counters), journal_(std::make_unique<JournalWriter>(path, counters,
        source, processStatus, retention))
{
    try
    {
        pending_.reserve(StorageQueueLimit);
        if (!httpSpy.path.empty())
            httpStore_ = std::make_unique<HttpSpyStore>(httpSpy.path, *journal_, source,
                httpSpy.days, httpSpy.bytes, std::move(httpSpy.statistics));
        thread_ = std::thread([this, enricher = std::move(enricher), refineProcesses,
            ownerChanges = std::move(ownerChanges)]() mutable
        {
            work(std::move(enricher), refineProcesses, ownerChanges);
        });
    }
    catch (const std::exception& error)
    {
        // Construction failures bypass the destructor; finish the session without masking the startup error.
        draining_.request_stop();
        JournalBatch batch;
        try { journal_->commit(batch, "failed: " + std::string(error.what()), true, draining_.get_token()); }
        catch (...) { journal_->rollback(); }
        throw;
    }
}

Storage::~Storage()
{
    // Drain accepted metadata during stack unwinding without reporting a successful stop.
    try { finish(std::uncaught_exceptions() ? "failed: Collection interrupted" : "stopped"); }
    catch (...) {}
}

const std::string& Storage::runId() const { return journal_->runId(); }

void Storage::enqueue(Observation observation, bool waitForCapacity)
{
    // Measure retained evidence once, outside the queue lock.
    const auto bytes = observation.memory();
    bool wake = false;
    {
        std::unique_lock lock(mutex_);
        if (waitForCapacity)
        {
            changed_.wait(lock, [this, id = observation.flowId]
            {
                return (queue_.size() < StorageQueueLimit && queueBytes_ < StorageQueueWaitBytes) ||
                    pending_.contains(id) || state_ != State::Accepting;
            });
            if (error_)
                std::rethrow_exception(error_);
        }
        if (state_ != State::Accepting)
        {
            ++counters_.storageLost;
            return;
        }

        // Collapse successive hello updates while preserving queue order.
        if (const auto found = pending_.find(observation.flowId); found != pending_.end())
        {
            auto& queued = *found->second;
            if (observation.lifecycleOnly)
            {
                const auto previous = queued.observation.closeReason.capacity();
                queued.observation.endedUs = observation.endedUs;
                queued.observation.closeReason = std::move(observation.closeReason);
                const auto current = queued.observation.closeReason.capacity();
                queued.bytes = queued.bytes - previous + current;
                queueBytes_ = queueBytes_ - previous + current;
                return;
            }
            if (queueBytes_ - queued.bytes + bytes > StorageQueueMaxBytes)
            {
                ++counters_.storageLost;
                return;
            }
            queueBytes_ = queueBytes_ - queued.bytes + bytes;
            queued.observation = std::move(observation);
            queued.bytes = bytes;
            return;
        }
        if (queue_.size() >= StorageQueueLimit || queueBytes_ + bytes > StorageQueueMaxBytes)
        {
            ++counters_.storageLost;
            return;
        }
        queueBytes_ += bytes;
        auto& queued = queue_.emplace_back(std::move(observation), bytes);
        pending_.emplace(queued.observation.flowId, &queued);

        // A datagram can arrive while the worker is coalescing a TCP batch.
        wake = queue_.size() == 1 || queue_.size() == ObservationBatchLimit ||
            (queue_.size() < ObservationBatchLimit && needsLiveBinding(queued.observation));
    }
    if (wake)
        changed_.notify_all();
}

void Storage::enqueue(EndpointEvent event, bool waitForCapacity, std::stop_token cancellation)
{
    // Endpoint diagnostics use a separate bounded queue and never block packet capture.
    bool limited = false;
    for (auto* value : {&event.provider, &event.kind, &event.result, &event.peer, &event.protocol,
        &event.cipher, &event.certificateId})
        if (value->size() > MaximumEventFieldLength)
        {
            std::string("Metadata exceeded the field limit").swap(*value);
            limited = true;
        }
    if (event.detail.size() > MaximumEventDetailLength)
    {
        limited = true;
        std::string(R"({"error":"Endpoint event exceeded the metadata limit"})").swap(event.detail);
    }
    if (limited)
    {
        event.report.reset();
        ++counters_.telemetryLost;
    }
    const auto bytes = event.memory();
    if (bytes > EventQueueMaxBytes)
    {
        ++counters_.telemetryLost;
        return;
    }
    {
        std::unique_lock lock(mutex_);
        auto capacity = [this, bytes]
        { return events_.size() < StorageQueueLimit && eventBytes_ + bytes <= EventQueueMaxBytes; };
        if (waitForCapacity)
            changed_.wait(lock, cancellation, [&] { return capacity() || state_ != State::Accepting; });
        if (!capacity() || state_ != State::Accepting || cancellation.stop_requested())
        {
            ++counters_.telemetryLost;
            return;
        }
        eventBytes_ += bytes;
        events_.push_back(std::move(event));
    }
    changed_.notify_all();
}

void Storage::openHttp(HttpSpyStorage options, std::string source)
{
    // Only the writer may prepare statements on the journal connection. Keep the store for delayed writes
    // and attribution after the last decoder stops, including when the next activation starts immediately.
    std::unique_lock lock(mutex_);
    if (state_ != State::Accepting || openHttp_.valid())
        throw std::runtime_error("The journal writer is unavailable");
    if (httpStore_)
        return;
    openHttp_ = std::packaged_task<void()>([this, options = std::move(options), source = std::move(source)]
    {
        auto store = std::make_unique<HttpSpyStore>(options.path, *journal_, source,
            options.days, options.bytes, options.statistics);
        std::lock_guard publish(mutex_);
        httpStore_ = std::move(store);
    });
    auto opened = openHttp_.get_future();
    lock.unlock();
    changed_.notify_all();
    opened.get();
}

void Storage::enqueue(HttpExchange exchange, bool waitForCapacity)
{
    // Decoded messages use their own bounded queue, and a newer state of a message replaces a queued older one.
    const auto bytes = exchange.memory();
    const auto key = std::pair{exchange.flowId, exchange.sequence};
    {
        std::unique_lock lock(mutex_);
        if (!httpStore_)
            return;
        auto capacity = [&]
        {
            const auto found = exchangeIndex_.find(key);
            const bool replacing = found != exchangeIndex_.end();
            const auto retained = exchangeBytes_ - (replacing ? found->second->memory() : 0);
            return (replacing || exchanges_.size() < StorageQueueLimit) && bytes <= StorageQueueMaxBytes - retained;
        };
        if (waitForCapacity)
        {
            if (bytes <= StorageQueueMaxBytes)
                changed_.wait(lock, [&] { return capacity() || state_ != State::Accepting; });
            if (error_)
                std::rethrow_exception(error_);
        }
        if (state_ != State::Accepting || !capacity())
        {
            ++counters_.storageLost;
            return;
        }
        if (const auto found = exchangeIndex_.find(key); found != exchangeIndex_.end())
        {
            exchangeBytes_ = exchangeBytes_ - found->second->memory() + bytes;
            *found->second = std::move(exchange);
        }
        else
        {
            exchangeBytes_ += bytes;
            exchanges_.push_back({std::move(exchange),
                std::chrono::steady_clock::now() + OwnerRefinementInitialDelay});
            exchangeIndex_.emplace(key, &exchanges_.back().exchange);
        }
    }
    changed_.notify_all();
}

JournalBatch Storage::take(bool& drained, std::vector<HttpExchange>& exchanges, bool refineProcesses)
{
    JournalBatch batch;
    {
        std::unique_lock lock(mutex_);
        // Let buffered process events arrive before decoded messages are attributed, using the bounded queue.
        auto exchangeReady = [&]
        {
            return !exchanges_.empty() && (!refineProcesses || state_ != State::Accepting ||
                exchanges_.front().ready <= std::chrono::steady_clock::now());
        };
        changed_.wait_for(lock, WorkerWaitInterval, [&]
        {
            return state_ != State::Accepting || openHttp_.valid() || !events_.empty() || !queue_.empty() ||
                exchangeReady();
        });
        if (openHttp_.valid())
        {
            auto open = std::move(openHttp_);
            lock.unlock();
            open();
            lock.lock();
        }

        // Sample short-lived sockets promptly even when earlier observations are waiting in the queue.
        if (state_ == State::Accepting && !queue_.empty() && queue_.size() < ObservationBatchLimit)
            changed_.wait_for(lock, BatchCoalesceWait, [&]
            {
                return state_ != State::Accepting || queue_.size() >= ObservationBatchLimit ||
                    (refineProcesses && std::ranges::any_of(queue_, needsLiveBinding, &QueuedObservation::observation));
            });

        // Transfer bounded batches and release their capacity before enrichment or database access.
        batch.observations.reserve(std::min(queue_.size(), ObservationBatchLimit));
        batch.events.reserve(std::min(events_.size(), EventBatchLimit));
        while (batch.observations.size() < ObservationBatchLimit && !queue_.empty())
        {
            auto& queued = queue_.front();
            pending_.erase(queued.observation.flowId);
            queueBytes_ -= queued.bytes;
            batch.observations.push_back(std::move(queued.observation));
            queue_.pop_front();
        }
        while (batch.events.size() < EventBatchLimit && !events_.empty())
        {
            eventBytes_ -= events_.front().memory();
            batch.events.push_back(std::move(events_.front()));
            events_.pop_front();
        }
        while (exchanges.size() < ObservationBatchLimit && exchangeReady())
        {
            auto& front = exchanges_.front().exchange;
            exchangeIndex_.erase(std::pair{front.flowId, front.sequence});
            exchangeBytes_ -= front.memory();
            exchanges.push_back(std::move(front));
            exchanges_.pop_front();
        }
        drained = state_ == State::Draining && queue_.empty() && events_.empty() && exchanges_.empty();
    }
    changed_.notify_all();
    return batch;
}

void Storage::work(Enricher enricher, bool refineProcesses, const OwnerChanges& ownerChanges)
{
    try
    {
        ProcessEnrichment enrichment(std::move(enricher), refineProcesses, counters_);
        for (;;)
        {
            bool drained;
            std::vector<HttpExchange> exchanges;
            auto batch = take(drained, exchanges, refineProcesses);
            bool final = enrichment.apply(batch, exchanges, drained,
                ownerChanges ? EventBatchLimit : ObservationBatchLimit);
            if (ownerChanges)
            {
                auto applyChanges = [&](std::span<const OwnerChange> changes)
                {
                    const auto first = batch.owners.size();
                    const bool complete = journal_->ownershipChanges(changes, batch);
                    for (auto index = first; index < batch.owners.size(); ++index)
                        enrichment.refine(batch.owners[index]);
                    return complete;
                };
                const auto changes = ownerChanges();
                if (!changes.empty())
                {
                    // Refresh this batch too, so consuming a notification cannot leave its new observations stale.
                    for (auto& observation : batch.observations)
                        if (!observation.lifecycleOnly)
                            enrichment.refine(observation);
                    for (auto& observation : batch.owners)
                        enrichment.refine(observation);
                }
                final = applyChanges(changes) && final;
                if (final)
                {
                    // Process verification can discover another lifetime while refining the final batch.
                    if (const auto discovered = ownerChanges(); !discovered.empty())
                    {
                        applyChanges(discovered);
                        final = false;
                    }
                }
            }

            // Commit accepted shutdown work before spending another writer wait on optional maintenance.
            if (!final && !draining_.stop_requested())
            {
                journal_->maintain();
                if (httpStore_)
                    httpStore_->maintain(false);
            }
            if (!final && batch.empty() && exchanges.empty() && !journal_->heartbeatDue() &&
                !(httpStore_ && httpStore_->due()))
                continue;
            journal_->commit(batch, final ? finalStatus_ : "running", final, draining_.get_token());
            if (httpStore_)
                httpStore_->commit(exchanges, final);
            if (final)
            {
                journal_->maintain(true);
                if (httpStore_)
                    httpStore_->maintain(true);
                std::lock_guard lock(mutex_);
                state_ = State::Stopped;
                break;
            }
        }
    }
    catch (...)
    {
        journal_->rollback();
        std::lock_guard lock(mutex_);
        error_ = std::current_exception();
        state_ = State::Failed;
        openHttp_ = {};
    }
    changed_.notify_all();
}

void Storage::check()
{
    std::lock_guard lock(mutex_);
    if (error_)
        std::rethrow_exception(error_);
}

void Storage::finish(std::string status)
{
    // Close admission once, wake every producer, and drain accepted work before releasing the session lifetime.
    std::lock_guard finishLock(finishMutex_);
    if (thread_.joinable())
    {
        {
            std::lock_guard lock(mutex_);
            if (state_ == State::Accepting)
            {
                finalStatus_ = std::move(status);
                state_ = State::Draining;
            }
        }
        draining_.request_stop();
        changed_.notify_all();
        thread_.join();
    }
    journal_->close();
    check();
}
}

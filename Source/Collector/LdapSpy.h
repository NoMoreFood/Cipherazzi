#pragma once

#include "Json.h"
#include "Storage.h"
#include "../Shared/FileSecurity.h"
#include "TraceSession.h"

namespace Cipherazzi
{
namespace LdapSpyDetail
{
bool parse(uint16_t id, Bytes payload, DWORD pid, EndpointEvent& row, Json& detail);
}

class LdapSpy
{
public:
    LdapSpy(Storage& storage, Counters& counters, uint32_t pid, uint64_t& sequence);
    ~LdapSpy();
    std::optional<std::string> stopReason() const;
    void stop() noexcept;

private:
    bool targetExited() const;
    static void WINAPI eventCallback(EVENT_RECORD* event) noexcept;
    static ULONG WINAPI bufferCallback(EVENT_TRACE_LOGFILEW* trace) noexcept;
    void event(const EVENT_RECORD& event);
    void record(EndpointEvent row, Json detail);

    Storage& storage_;
    Counters& counters_;
    DWORD pid_;
    FileSecurity::Handle target_{nullptr, CloseHandle};
    int64_t startedUs_{};
    std::string image_;
    std::wstring registryPath_;
    TraceSession session_;
    TRACEHANDLE trace_{INVALID_PROCESSTRACE_HANDLE};
    std::thread thread_;
    ULONG traceResult_{};
    std::atomic<bool> finished_{};
    uint32_t lost_{};
    uint64_t& sequence_;
};
}

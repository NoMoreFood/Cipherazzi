#pragma once

#include "Json.h"
#include "Storage.h"
#include "../Shared/FileSecurity.h"
#include <evntrace.h>
#include <evntcons.h>

namespace Cipherazzi
{
class LdapSpy
{
public:
    LdapSpy(Storage& storage, Counters& counters, uint32_t pid, uint64_t& sequence);
    ~LdapSpy();
    void check() const;
    uint32_t pid() const { return pid_; }
    bool targetExited() const;
    void stop() noexcept;

private:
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
    std::wstring registryPath_, sessionName_;
    std::vector<uint8_t> properties_;
    TRACEHANDLE session_{};
    TRACEHANDLE trace_{INVALID_PROCESSTRACE_HANDLE};
    std::thread thread_;
    std::atomic<ULONG> traceError_{};
    uint32_t lost_{};
    uint64_t& sequence_;
};
}

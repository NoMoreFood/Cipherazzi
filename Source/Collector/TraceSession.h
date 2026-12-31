#pragma once

#include "Model.h"
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <cstring>
#include <cwchar>

namespace Cipherazzi
{
// A collector owns the real-time session. Each consumer drains and closes its own trace handle.
class TraceSession
{
public:
    TraceSession() = default;
    TraceSession(const TraceSession&) = delete;
    TraceSession& operator=(const TraceSession&) = delete;
    ~TraceSession() { stop(); }

    ULONG start(std::wstring_view prefix)
    {
        stopAbandonedSessions(prefix);
        name = std::wstring(prefix) + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
        const auto nameBytes = (name.size() + 1) * sizeof(wchar_t);
        storage_.resize(sizeof(EVENT_TRACE_PROPERTIES) + nameBytes);
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(storage_.data());
        properties->Wnode.BufferSize = static_cast<ULONG>(storage_.size());
        properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        properties->Wnode.ClientContext = 2;
        properties->BufferSize = 64;
        properties->MinimumBuffers = 4;
        properties->MaximumBuffers = 32;
        properties->FlushTimer = 1;
        properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        std::memcpy(storage_.data() + properties->LoggerNameOffset, name.c_str(), nameBytes);
        const auto result = StartTraceW(&handle, name.c_str(), properties);
        if (result != ERROR_SUCCESS)
            handle = 0;
        return result;
    }

    void flush() { control(EVENT_TRACE_CONTROL_FLUSH); }
    ULONG stop() noexcept
    {
        const auto result = control(EVENT_TRACE_CONTROL_STOP);
        handle = 0;
        return result;
    }

    std::wstring name;
    TRACEHANDLE handle{};

private:
    ULONG control(ULONG action) noexcept
    {
        return handle ? ControlTraceW(handle, name.c_str(),
            reinterpret_cast<EVENT_TRACE_PROPERTIES*>(storage_.data()), action) : ERROR_SUCCESS;
    }

    static void stopAbandonedSessions(std::wstring_view prefix)
    {
        // Windows can be configured for more than the default number of trace sessions.
        constexpr size_t NameBytes = 1024 * sizeof(wchar_t), Size = sizeof(EVENT_TRACE_PROPERTIES) + 2 * NameBytes;
        std::vector<uint8_t> storage;
        std::vector<EVENT_TRACE_PROPERTIES*> list;
        ULONG count = 32, result;
        do
        {
            storage.assign(count * Size, 0);
            list.resize(count);
            for (size_t index = 0; index < count; ++index)
            {
                auto* entry = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(storage.data() + index * Size);
                entry->Wnode.BufferSize = static_cast<ULONG>(Size);
                entry->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
                entry->LogFileNameOffset = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) + NameBytes);
                list[index] = entry;
            }
            result = QueryAllTracesW(list.data(), count, &count);
        } while (result == ERROR_MORE_DATA && count > list.size());
        if (result != ERROR_SUCCESS)
            return;

        // A killed collector can leave its ETW sessions running. Only reclaim sessions with a known dead owner.
        for (ULONG index = 0; index < count; ++index)
        {
            if (!list[index]->LoggerNameOffset)
                continue;
            const std::wstring_view logger(reinterpret_cast<const wchar_t*>(
                reinterpret_cast<const uint8_t*>(list[index]) + list[index]->LoggerNameOffset));
            if (!logger.starts_with(prefix))
                continue;
            const auto suffix = logger.substr(prefix.size());
            const auto dash = suffix.find_first_not_of(L"0123456789");
            if (!dash || dash == suffix.npos || suffix[dash] != L'-' || dash + 1 == suffix.size() ||
                suffix.find_first_not_of(L"0123456789", dash + 1) != suffix.npos)
                continue;
            const auto pid = std::wcstoul(suffix.data(), nullptr, 10);
            const auto raw = OpenProcess(SYNCHRONIZE, FALSE, pid);
            const bool gone = !raw && GetLastError() == ERROR_INVALID_PARAMETER;
            std::unique_ptr<void, decltype(&CloseHandle)> owner(raw, CloseHandle);
            if (gone || (owner && WaitForSingleObject(owner.get(), 0) == WAIT_OBJECT_0))
                ControlTraceW(0, logger.data(), list[index], EVENT_TRACE_CONTROL_STOP);
        }
    }

    std::vector<uint8_t> storage_;
};
}

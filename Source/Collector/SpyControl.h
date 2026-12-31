#pragma once

#include "../Shared/FileSecurity.h"
#include "Json.h"
#include <array>

namespace Cipherazzi
{
// One local transaction per connection. The capture control loop serializes changes with source shutdown.
class SpyControl
{
public:
    explicit SpyControl(const std::string& runId)
    {
        // Bind the pipe to this journal run. A split-token owner must not be able to rewrite its permissions.
        PSECURITY_DESCRIPTOR raw{};
        FileSecurity::require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &raw, nullptr), "Build spy control permissions");
        std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), raw, FALSE};
        const auto name = L"\\\\.\\pipe\\Cipherazzi.Spy." + std::wstring(runId.begin(), runId.end());
        const auto pipe = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, ReplyBytes, RequestBytes, 0, &security);
        FileSecurity::require(pipe != INVALID_HANDLE_VALUE, "Create spy control pipe");
        pipe_.reset(pipe);
    }

    void poll(const auto& handle)
    {
        // Never wait for input or for a client to read a reply. Reuse the instance after the client closes.
        if (ConnectNamedPipe(pipe_.get(), nullptr))
            return;
        const auto state = GetLastError();
        if (state == ERROR_PIPE_LISTENING)
            return;
        if (state != ERROR_PIPE_CONNECTED || (deadline_ && GetTickCount64() >= deadline_))
        {
            disconnect();
            return;
        }
        if (answered_)
            return;
        if (!deadline_)
            deadline_ = GetTickCount64() + ClientTimeoutMs;

        std::array<char, RequestBytes> buffer;
        DWORD length{};
        if (!ReadFile(pipe_.get(), buffer.data(), RequestBytes, &length, nullptr))
        {
            if (GetLastError() != ERROR_NO_DATA)
                disconnect();
            return;
        }

        // A rejected command only affects the requesting Viewer.
        std::string reply;
        try
        {
            const auto request = Json::parse(std::string_view(buffer.data(), length), 2, true);
            reply = handle(request).dump(true);
            if (reply.size() > ReplyBytes)
                throw std::runtime_error("The spy status exceeds the pipe message limit");
        }
        catch (const std::exception& error)
        {
            reply = Json{{"Error", error.what()}}.dump(true);
        }
        DWORD written{};
        answered_ = WriteFile(pipe_.get(), reply.data(), static_cast<DWORD>(reply.size()), &written, nullptr) &&
            written == reply.size();
        deadline_ = GetTickCount64() + ClientTimeoutMs;
        if (!answered_)
            disconnect();
    }

private:
    void disconnect()
    {
        DisconnectNamedPipe(pipe_.get());
        ConnectNamedPipe(pipe_.get(), nullptr);
        deadline_ = 0;
        answered_ = false;
    }

    static constexpr DWORD RequestBytes = 512, ReplyBytes = 16384, ClientTimeoutMs = 2000;
    FileSecurity::Handle pipe_{nullptr, CloseHandle};
    ULONGLONG deadline_{};
    bool answered_{};
};
}

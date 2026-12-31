#pragma once

#include "Model.h"
#include "../Shared/FileSecurity.h"
#include <functional>

namespace Cipherazzi
{
inline constexpr size_t DivertCaptureLimit = 65575;

struct LoopbackFile
{
    const wchar_t* name;
    DWORD size;
    std::string_view digest;
};

// These hashes pin the files from the WinDivert archive verified by Build/Restore.ps1.
inline constexpr LoopbackFile LoopbackFiles[]{
    {L"WinDivert.dll", 47616, "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"},
    {L"WinDivert64.sys", 94144, "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"},
    {L"LICENSE", 61349, "14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628"}
};

std::filesystem::path collectorPath();
std::vector<uint8_t> readLoopbackFile(const std::filesystem::path& path, const LoopbackFile& expected,
    FileSecurity::Handle* retained = nullptr);

class LoopbackLibrary
{
public:
    static bool available();
    HMODULE load(const std::filesystem::path& executable);

private:
    std::filesystem::path verify(const std::filesystem::path& executable);
    FileSecurity::Handle directory_{nullptr, CloseHandle};
    FileSecurity::Handle library_{nullptr, CloseHandle};
    FileSecurity::Handle driver_{nullptr, CloseHandle};
    std::unique_ptr<std::remove_pointer_t<HMODULE>, decltype(&FreeLibrary)> module_{nullptr, FreeLibrary};
};

enum class CaptureMode;

class DivertCapture
{
public:
    using Sink = std::function<void(Bytes, int64_t, bool)>;
    DivertCapture(Sink sink, Counters& counters, CaptureMode mode);
    ~DivertCapture();
    DivertCapture(const DivertCapture&) = delete;
    DivertCapture& operator=(const DivertCapture&) = delete;
    void check();
    void stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}

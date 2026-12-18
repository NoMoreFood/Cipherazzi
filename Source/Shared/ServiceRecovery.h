#pragma once

#include "FileSecurity.h"
#include <iterator>
#include <string_view>

namespace Cipherazzi::ServiceSupport
{
inline constexpr wchar_t CollectorName[] = L"Cipherazzi";

inline void configureRecovery(SC_HANDLE service, std::wstring_view name)
{
    // Windows repeats the final restart delay until the collector runs for a day without a failure.
    if (name == CollectorName)
    {
        constexpr DWORD RestartDelayFirstMs = 5000;
        constexpr DWORD RestartDelaySecondMs = 15000;
        constexpr DWORD RestartDelaySubsequentMs = 60000;
        constexpr DWORD FailureResetPeriodSeconds = 86400;
        SC_ACTION actions[]{{SC_ACTION_RESTART, RestartDelayFirstMs}, {SC_ACTION_RESTART, RestartDelaySecondMs},
            {SC_ACTION_RESTART, RestartDelaySubsequentMs}};
        SERVICE_FAILURE_ACTIONSW failure{FailureResetPeriodSeconds, nullptr, nullptr,
            static_cast<DWORD>(std::size(actions)), actions};
        FileSecurity::require(ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &failure),
            "Configure collector restarts");
    }

    // Include services that report an error while allowing intentional stops.
    SERVICE_FAILURE_ACTIONS_FLAG failures{TRUE};
    FileSecurity::require(ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &failures),
        "Configure service recovery");
}
}

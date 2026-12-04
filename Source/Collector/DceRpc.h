#pragma once

#include "Model.h"
#include "Json.h"

namespace Cipherazzi
{
inline constexpr size_t RpcHeaderBytes = 16;
[[nodiscard]] inline bool validRpcHeader(Bytes bytes)
{
    return bytes.size() >= RpcHeaderBytes && bytes[0] == 5 && bytes[1] == 0 && (bytes[4] == 0x10 || bytes[4] == 0);
}

inline uint16_t rpcLength(Bytes bytes) { return bytes[4] == 0x10 ? little16(bytes, 8) : be16(bytes, 8); }

// Reads one complete connection-oriented DCE/RPC PDU; bind and alter-context PDUs yield authentication evidence.
[[nodiscard]] bool parseRpcBind(Bytes pdu, Json& fields);
}

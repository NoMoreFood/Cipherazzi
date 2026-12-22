#pragma once

#include "Framing.h"
#include "Tls.h"

namespace Cipherazzi
{
[[nodiscard]] bool parseEapol(Bytes bytes, Json& fields);
[[nodiscard]] bool parseRadius(Bytes bytes, bool client, Json& fields);
enum class Startup { Unknown, Incomplete, Observed, Upgrade };
[[nodiscard]] Startup parseKafka(Bytes bytes, FramedMessage& message);
[[nodiscard]] Startup parseStartup(Bytes bytes, uint16_t port, bool server, FramedMessage& message);
[[nodiscard]] bool parseStun(Bytes bytes, Json& fields);
[[nodiscard]] bool parseDns(Bytes bytes, bool client, Json& fields);
void recordTransportHello(Json& fields, const std::string& prefix, const Hello& hello);
}

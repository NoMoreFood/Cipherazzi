#pragma once

#include "Framing.h"

namespace Cipherazzi
{
[[nodiscard]] bool parseRadius(Bytes bytes, bool client, Json& fields);
enum class Startup { Unknown, Incomplete, Observed, Upgrade };
[[nodiscard]] Startup parseKafka(Bytes bytes, FramedMessage& message);
[[nodiscard]] Startup parseStartup(Bytes bytes, uint16_t port, bool server, FramedMessage& message);
[[nodiscard]] bool parseDns(Bytes bytes, bool client, Json& fields);
}

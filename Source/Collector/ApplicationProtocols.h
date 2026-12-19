#pragma once

#include "Framing.h"

namespace Cipherazzi
{
[[nodiscard]] bool parseRadius(Bytes bytes, bool client, Json& fields);
[[nodiscard]] bool parseDns(Bytes bytes, bool client, Json& fields);
}

#pragma once

#include "Sqlite.h"
#include "Transport.h"
#include <filesystem>

namespace Cipherazzi::Tests
{
using Buffer = std::vector<uint8_t>;
using Sqlite::scalar;

void require(bool result, const char* message);
Sqlite::Database openDb(const std::filesystem::path& path, int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
void word(Buffer& bytes, uint16_t value);
void append(Buffer& bytes, Bytes value);
Buffer fromHex(const std::string& text);
Buffer hello(bool client, uint16_t version = 0x0304, bool retry = false, bool ech = false, Bytes extensions = {});
Buffer record(Bytes payload, uint8_t type = 22);
TransportPacket packet(Bytes bytes, uint32_t sequence, bool client = true, uint8_t flags = 0x18);
Buffer ipTransport(Bytes payload, bool ipv6, bool udp = true, bool client = true, uint16_t port = 443);
}

#include "SmbPipe.h"
#include "DceRpc.h"
#include <algorithm>

namespace Cipherazzi
{
static constexpr size_t MaxTrees = 32, MaxPending = 64, MaxPipes = 64, MaxRpcBytes = 256 * 1024;

static Bytes content(Bytes message, size_t offset, size_t length, size_t minimum)
{
    return length && offset >= minimum && offset <= message.size() && length <= message.size() - offset ?
        message.subspan(offset, length) : Bytes{};
}

static std::array<uint8_t, 16> fileId(Bytes message, size_t offset)
{
    std::array<uint8_t, 16> result{};
    std::copy_n(message.begin() + offset, result.size(), result.begin());
    return result;
}

size_t SmbPipeInspection::memory() const
{
    size_t result = trees_.capacity() * sizeof(Tree) + pending_.capacity() * sizeof(Pending) +
        pipes_.capacity() * sizeof(Pipe) + legacyTrees_.capacity() * sizeof(LegacyTree) +
        legacyPending_.capacity() * sizeof(LegacyPending);
    for (const auto& pipe : pipes_)
        for (const auto& rpc : pipe.rpc)
            result += rpc.capacity();
    return result;
}

SmbPipeInspection::Pipe* SmbPipeInspection::pipe(uint64_t session, uint32_t tree, Bytes file)
{
    if (file.size() != 16)
        return nullptr;
    const auto found = std::ranges::find_if(pipes_, [&](const Pipe& item)
    {
        return !item.legacy && item.session == session && item.tree == tree &&
            std::ranges::equal(item.file, file);
    });
    return found == pipes_.end() ? nullptr : &*found;
}

SmbPipeInspection::Pipe* SmbPipeInspection::legacyPipe(uint16_t user, uint16_t tree, uint16_t file)
{
    const auto found = std::ranges::find_if(pipes_, [&](const Pipe& item)
    {
        return item.legacy && item.session == user && item.tree == tree &&
            little16(item.file, 0) == file;
    });
    return found == pipes_.end() ? nullptr : &*found;
}

void SmbPipeInspection::addPipe(Pipe pipe)
{
    if (pipes_.size() == MaxPipes)
    {
        forgetPending(pipes_.front());
        for (const auto& rpc : pipes_.front().rpc)
            rpcBytes_ -= rpc.size();
        pipes_.erase(pipes_.begin());
    }
    pipes_.push_back(std::move(pipe));
}

void SmbPipeInspection::forgetPending(const Pipe& pipe)
{
    if (pipe.legacy)
    {
        const uint16_t fid = little16(pipe.file, 0);
        std::erase_if(legacyPending_, [&](const LegacyPending& item)
        {
            return item.user == pipe.session && item.tree == pipe.tree && item.file == fid &&
                (item.command == 0x2e || item.command == 0x25);
        });
    }
    else
        std::erase_if(pending_, [&](const Pending& item)
        {
            return item.session == pipe.session && item.tree == pipe.tree && item.file == pipe.file &&
                (item.command == 8 || item.command == 11);
        });
}

void SmbPipeInspection::recountRpcBytes()
{
    rpcBytes_ = 0;
    for (const auto& pipe : pipes_)
        for (const auto& rpc : pipe.rpc)
            rpcBytes_ += rpc.size();
}

void SmbPipeInspection::append(Pipe& pipe, int direction, Bytes bytes, Json& fields)
{
    // A damaged or oversized pipe stream cannot be resynchronized without risking an invented bind.
    if (direction < 0 || direction > 1 || pipe.disabled[direction] || bytes.empty())
        return;
    auto& rpc = pipe.rpc[direction];
    auto disable = [&]
    {
        rpcBytes_ -= rpc.size();
        std::vector<uint8_t>().swap(rpc);
        pipe.disabled[direction] = true;
    };
    if (bytes.size() > MaxRpcBytes - rpcBytes_)
        return disable();
    rpc.insert(rpc.end(), bytes.begin(), bytes.end());
    rpcBytes_ += bytes.size();
    while (rpc.size() >= RpcHeaderBytes)
    {
        if (!validRpcHeader(rpc))
            break;
        const size_t length = rpcLength(rpc);
        if (length < RpcHeaderBytes)
            break;
        if (rpc.size() < length)
            return;
        Json parsed;
        if (!parseRpcBind(Bytes(rpc).first(length), parsed))
            break;
        if (parsed.contains("rpc_bind"))
        {
            auto bind = std::move(parsed["rpc_bind"]);
            bind["transport"] = "SMB named pipe";
            if (!fields.contains("rpc_bind_events"))
                fields["rpc_bind_events"] = Json::array();
            if (fields["rpc_bind_events"].size() < 64)
                fields["rpc_bind_events"].push_back(std::move(bind));
            else
                fields["rpc_bind_events_dropped"] = fields.value("rpc_bind_events_dropped", 0) + 1;
            fields["smb_named_pipe_rpc_observed"] = true;
        }
        rpc.erase(rpc.begin(), rpc.begin() + length);
        rpcBytes_ -= length;
    }
    if (rpc.size() >= RpcHeaderBytes)
        disable();
}

void SmbPipeInspection::feed(Bytes message, int direction, Json& fields)
{
    if (message.size() >= 4 && message[0] == 0xff && message[1] == 'S' &&
        message[2] == 'M' && message[3] == 'B')
    {
        feedLegacy(message, direction, fields);
        return;
    }

    auto hasTree = [&](uint64_t session, uint32_t tree)
    {
        return std::ranges::any_of(trees_,
            [&](const Tree& item) { return item.session == session && item.id == tree; });
    };
    auto dropTree = [&](uint64_t session, uint32_t tree)
    {
        std::erase_if(trees_, [&](const Tree& item) { return item.session == session && item.id == tree; });
        std::erase_if(pending_, [&](const Pending& item) { return item.session == session && item.tree == tree; });
        std::erase_if(pipes_, [&](const Pipe& item) { return !item.legacy && item.session == session &&
            item.tree == tree; });
        recountRpcBytes();
    };

    auto dropPipe = [&](uint64_t session, uint32_t tree, const auto& file)
    {
        std::erase_if(pipes_, [&](const Pipe& item)
        {
            return !item.legacy && item.session == session && item.tree == tree && item.file == file;
        });
        recountRpcBytes();
    };

    // Every command in a compound has its own SMB2 header, and offsets are relative to that header.
    for (size_t count = 0; count < MaximumSmbCommands && message.size() >= Smb2HeaderBytes; ++count)
    {
        if (message[0] != 0xfe || message[1] != 'S' || message[2] != 'M' || message[3] != 'B' ||
            little16(message, 4) != Smb2HeaderBytes)
            return;
        const size_t next = little32(message, 20);
        if (!validNextCommand(next, message.size()))
            return;
        const Bytes part = next ? message.first(next) : message;

        // For variable-length commands the structure size includes the first byte of the variable buffer.
        auto hasStructure = [&](uint16_t size)
        {
            return part.size() >= Smb2HeaderBytes + (size & ~1u) && little16(part, Smb2HeaderBytes) == size;
        };
        const uint16_t command = little16(part, 12);
        const uint32_t flags = little32(part, 16);
        const bool response = (flags & 1) != 0, related = (flags & 4) != 0;
        const uint32_t status = response ? little32(part, 8) : 0;
        const uint64_t messageId = little64(part, 24), session = little64(part, 40);
        const uint32_t tree = little32(part, 36);

        // Related operations can inherit a previous header or an all-ones FileId, which is not resolved here.
        if (!related && session && direction >= 0 && direction <= 1)
        {
            if (!response)
            {
                if (command == 2 && hasStructure(4))
                {
                    std::erase_if(trees_, [&](const Tree& item) { return item.session == session; });
                    std::erase_if(pending_, [&](const Pending& item) { return item.session == session; });
                    std::erase_if(pipes_, [&](const Pipe& item) { return !item.legacy && item.session == session; });
                    recountRpcBytes();
                }
                else if (command == 4 && hasStructure(4))
                    dropTree(session, tree);
                else
                {
                    Pending pending{session, messageId, tree, {}, static_cast<uint8_t>(command), direction};
                    bool keep = false;
                    if (command == 3 && hasStructure(9))
                    {
                        const auto name = content(part, little16(part, 68), little16(part, 70), 72);
                        keep = !name.empty() && name.size() % 2 == 0;
                    }
                    else if (command == 5 && hasStructure(57))
                    {
                        const auto name = content(part, little16(part, 108), little16(part, 110), 120);
                        keep = !name.empty() && name.size() % 2 == 0 &&
                            hasTree(session, tree);
                    }
                    else if (command == 8 && hasStructure(49) &&
                        little32(part, 100) == 0 && pipe(session, tree, part.subspan(80, 16)))
                    {
                        pending.file = fileId(part, 80);
                        keep = true;
                    }
                    else if (command == 9 && hasStructure(49) &&
                        little32(part, 96) == 0)
                    {
                        if (auto* opened = pipe(session, tree, part.subspan(80, 16)))
                        {
                            const auto data = content(part, little16(part, 66), little32(part, 68), 112);
                            append(*opened, direction, data, fields);
                        }
                    }
                    else if (command == 11 && hasStructure(57) &&
                        little32(part, 68) == 0x0011c017)
                    {
                        if (auto* opened = pipe(session, tree, part.subspan(72, 16)))
                        {
                            const size_t size = little32(part, 92);
                            const auto data = content(part, little32(part, 88), size, 120);
                            if (!size || !data.empty())
                            {
                                append(*opened, direction, data, fields);
                                pending.file = fileId(part, 72);
                                keep = true;
                            }
                        }
                    }
                    else if (command == 6 && hasStructure(24))
                    {
                        const auto file = fileId(part, 72);
                        dropPipe(session, tree, file);
                        std::erase_if(pending_, [&](const Pending& item)
                            { return item.session == session && item.tree == tree && item.file == file; });
                    }
                    if (keep)
                    {
                        std::erase_if(pending_, [&](const Pending& item)
                        {
                            return item.session == session && item.message == messageId &&
                                item.direction == direction;
                        });
                        if (pending_.size() == MaxPending)
                            pending_.erase(pending_.begin());
                        pending_.push_back(pending);
                    }
                }
            }
            else if (status != 0x00000103)
            {
                const auto matched = std::ranges::find_if(pending_, [&](const Pending& item)
                {
                    return item.session == session && item.message == messageId && item.command == command &&
                        item.direction != direction;
                });
                if (matched != pending_.end())
                {
                    const Pending pending = *matched;
                    pending_.erase(matched);
                    if (status == 0 && command == 3 && tree && hasStructure(16))
                    {
                        dropTree(session, tree);
                        if (part[66] == 2)
                        {
                            if (trees_.size() == MaxTrees)
                                dropTree(trees_.front().session, trees_.front().id);
                            trees_.push_back({session, tree});
                        }
                    }
                    else if (status == 0 && command == 5 && hasStructure(89) &&
                        hasTree(session, pending.tree))
                    {
                        const auto file = fileId(part, 128);
                        if (!std::ranges::all_of(file, [](uint8_t byte) { return byte == 0xff; }))
                        {
                            if (auto* opened = pipe(session, pending.tree, file))
                                forgetPending(*opened);
                            dropPipe(session, pending.tree, file);
                            addPipe({session, pending.tree, file});
                        }
                    }
                    else if (status == 0 && command == 8 && hasStructure(17) &&
                        little32(part, 76) == 0)
                    {
                        if (auto* opened = pipe(session, pending.tree, pending.file))
                        {
                            const auto data = content(part, part[66], little32(part, 68), 80);
                            append(*opened, direction, data, fields);
                        }
                    }
                    else if (status == 0 && command == 11 && hasStructure(49) &&
                        little32(part, 68) == 0x0011c017 &&
                        pending.file == fileId(part, 72))
                    {
                        if (auto* opened = pipe(session, pending.tree, pending.file))
                        {
                            const auto data = content(part, little32(part, 96), little32(part, 100), 112);
                            append(*opened, direction, data, fields);
                        }
                    }
                }
            }
        }
        if (!next)
            return;
        message = message.subspan(next);
    }
}

void SmbPipeInspection::feedLegacy(Bytes message, int direction, Json& fields)
{
    if (direction < 0 || direction > 1 || message.size() < 35)
        return;
    // Chained SMB1 commands can change user or tree identity within one frame; inspect standalone commands only.
    const size_t wordBytes = size_t(message[32]) * 2;
    if (wordBytes > message.size() - 35)
        return;
    const size_t dataStart = 35 + wordBytes;
    const size_t dataLength = little16(message, 33 + wordBytes);
    if (dataLength != message.size() - dataStart)
        return;
    const Bytes words = message.subspan(33, wordBytes);
    const uint8_t command = message[4];
    const bool andx = command == 0x73 || command == 0x75 || command == 0xa2 ||
        command == 0x2d || command == 0x2e || command == 0x2f || command == 0x74;
    if (andx && (wordBytes < 4 || words[0] != 0xff))
        return;

    const bool response = (message[9] & 0x80) != 0;
    const uint32_t status = little32(message, 5);
    const uint32_t process = uint32_t(little16(message, 12)) << 16 | little16(message, 26);
    const uint16_t tree = little16(message, 24), user = little16(message, 28), mid = little16(message, 30);
    auto dropPipes = [&](auto predicate)
    {
        std::erase_if(pipes_, [&](const Pipe& item) { return item.legacy && predicate(item); });
        recountRpcBytes();
    };

    auto dropFile = [&](uint16_t fid)
    {
        dropPipes([&](const Pipe& item)
        {
            return item.session == user && item.tree == tree && little16(item.file, 0) == fid;
        });
    };
    auto knownTree = [&]
    {
        return std::ranges::any_of(legacyTrees_,
            [&](const LegacyTree& item) { return item.user == user && item.id == tree; });
    };
    auto dropLegacyTree = [&](uint16_t owner, uint16_t tid)
    {
        std::erase_if(legacyTrees_, [&](const LegacyTree& item) { return item.user == owner && item.id == tid; });
        std::erase_if(legacyPending_,
            [&](const LegacyPending& item) { return item.user == owner && item.tree == tid; });
        dropPipes([&](const Pipe& item) { return item.session == owner && item.tree == tid; });
    };

    auto appendData = [&](uint16_t fid, size_t offset, size_t length)
    {
        const Bytes data = content(message, offset, length, dataStart);
        auto* opened = legacyPipe(user, tree, fid);
        if (!opened || data.empty())
            return false;
        append(*opened, direction, data, fields);
        return true;
    };

    // Pair replies by process and multiplex ID, then scope handles to the returned user and tree IDs.
    if (!response)
    {
        if (command == 0x71 && words.empty())
        {
            dropLegacyTree(user, tree);
            return;
        }
        if (command == 0x74 && words.size() == 4)
        {
            std::erase_if(legacyTrees_, [&](const LegacyTree& item) { return item.user == user; });
            std::erase_if(legacyPending_, [&](const LegacyPending& item) { return item.user == user; });
            dropPipes([&](const Pipe& item) { return item.session == user; });
            return;
        }
        if (command == 0x04 && words.size() == 6)
        {
            const uint16_t fid = little16(words, 0);
            std::erase_if(legacyPending_,
                [&](const LegacyPending& item) { return item.user == user && item.tree == tree && item.file == fid; });
            dropFile(fid);
            return;
        }

        LegacyPending pending{process, user, tree, mid, 0, command, direction};
        bool keep = false;
        if (command == 0x75 && words.size() == 8)
        {
            pending.disconnectTree = (little16(words, 4) & 1) != 0;
            keep = little16(words, 6) <= dataLength;
        }
        else if (command == 0xa2 && words.size() == 48 && knownTree())
            keep = little16(words, 5) && little16(words, 5) <= dataLength;
        else if (command == 0x2e && (words.size() == 20 || words.size() == 24))
        {
            pending.file = little16(words, 4);
            keep = legacyPipe(user, tree, pending.file) != nullptr;
        }
        else if (command == 0x2f && (words.size() == 24 || words.size() == 28))
        {
            const uint16_t fid = little16(words, 4);
            const size_t length = size_t(little16(words, 18)) << 16 | little16(words, 20);
            appendData(fid, little16(words, 22), length);
        }
        else if (command == 0x25 && words.size() == 32 &&
            little16(words, 0) == 0 && little16(words, 18) == 0 &&
            words[26] == 2 && little16(words, 28) == 0x26 &&
            little16(words, 2) == little16(words, 22))
        {
            pending.file = little16(words, 30);
            keep = appendData(pending.file, little16(words, 24), little16(words, 22));
        }
        if (keep)
        {
            std::erase_if(legacyPending_, [&](const LegacyPending& item)
            {
                return item.process == process && item.message == mid && item.command == command &&
                    item.direction == direction;
            });
            if (legacyPending_.size() == MaxPending)
                legacyPending_.erase(legacyPending_.begin());
            legacyPending_.push_back(pending);
        }
        return;
    }

    const auto matched = std::ranges::find_if(legacyPending_, [&](const LegacyPending& item)
    {
        return item.process == process && item.message == mid && item.command == command &&
            item.direction != direction;
    });
    if (matched == legacyPending_.end())
        return;
    const LegacyPending pending = *matched;
    legacyPending_.erase(matched);
    const bool morePipeData = command == 0x25 &&
        ((little16(message, 10) & 0x4000) ? status == 0x80000005 : status == 0x00ea0001);
    if (status && !morePipeData)
        return;
    if (command == 0x75 && (words.size() == 6 || words.size() == 14) &&
        user == pending.user && tree)
    {
        // A successful connect replaces the returned TID; the disconnect flag also retires the old header TID.
        if (pending.disconnectTree && pending.tree)
            dropLegacyTree(pending.user, pending.tree);
        dropLegacyTree(user, tree);
        if (dataLength < 4 || !std::equal(message.begin() + dataStart, message.begin() + dataStart + 4, "IPC\0"))
            return;
        if (legacyTrees_.size() == MaxTrees)
            dropLegacyTree(legacyTrees_.front().user, legacyTrees_.front().id);
        legacyTrees_.push_back({user, tree});
    }
    else if (command == 0xa2 && (words.size() == 68 || words.size() == 84) && user == pending.user &&
        tree == pending.tree && knownTree() && (little16(words, 63) == 1 || little16(words, 63) == 2))
    {
        const uint16_t fid = little16(words, 5);
        if (auto* opened = legacyPipe(user, tree, fid))
            forgetPending(*opened);
        dropFile(fid);
        std::array<uint8_t, 16> file{};
        file[0] = static_cast<uint8_t>(fid);
        file[1] = static_cast<uint8_t>(fid >> 8);
        addPipe({user, tree, file, true});
    }
    else if (command == 0x2e && words.size() == 24 &&
        user == pending.user && tree == pending.tree)
    {
        const size_t length = size_t(little16(words, 14)) << 16 | little16(words, 10);
        appendData(pending.file, little16(words, 12), length);
    }
    else if (command == 0x25 && words.size() == 20 &&
        user == pending.user && tree == pending.tree && little16(words, 0) == 0 &&
        little16(words, 6) == 0 && little16(words, 2) >= little16(words, 12) &&
        little16(words, 16) == 0 && words[18] == 0)
    {
        const size_t length = little16(words, 12);
        appendData(pending.file, little16(words, 14), length);
    }
}
}

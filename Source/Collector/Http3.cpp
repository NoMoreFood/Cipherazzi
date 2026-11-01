#include "Http3.h"

#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>

namespace Cipherazzi
{
namespace Http3Detail
{
constexpr size_t Limit = 262144, MaximumStreams = 256;
constexpr uint64_t MaximumOffset = (uint64_t{1} << 62) - 1;
constexpr std::string_view CanceledPush = "The HTTP/3 push was canceled.";
using QuicDetail::quicInteger;
}
using namespace Http3Detail;

Http3Flow::Http3Flow(HttpSpy& owner, const Observation& observation) : owner_(owner),
    version_(observation.quicVersion), lastUs_(observation.firstUs)
{
    base_.flowId = observation.flowId;
    base_.flowStartedUs = base_.startedUs = observation.firstUs;
    base_.client = observation.source;
    base_.server = observation.destination;
    base_.transport = "QUIC";
    base_.scheme = "https";
    base_.version = "HTTP/3";
}

void Http3Flow::hello(const Hello& hello)
{
    generation_ = UINT64_MAX;
    if (hello.client)
    {
        random_ = hello.random;
        haveClient_ = true;
        base_.host = hello.sni;
        offered_ |= hello.alpn.find("h3") != std::string::npos;
        if (offered_ && !counted_)
        {
            ++owner_.tlsFlows;
            counted_ = true;
        }
    }
    else if (!hello.retry)
        cipher_ = hello.cipher;
}

Http3Flow::Protection Http3Flow::protect(Bytes secret, bool header) const
{
    Protection result;
    const bool sha384 = cipher_ == 0x1302;
    const auto prefix = version_ == 1 ? "quic " : "quicv2 ";
    const size_t length = cipher_ == 0x1301 ? 16 : 32;
    const auto key = TlsDetail::expandLabel(sha384, secret, std::string(prefix) + "key", length);
    const auto iv = TlsDetail::expandLabel(sha384, secret, std::string(prefix) + "iv", 12);
    result.secret.assign(secret.begin(), secret.end());
    std::copy(iv.begin(), iv.end(), result.iv.begin());
    result.aead = Aead(cipher_ == 0x1303 ? Aead::Kind::ChaCha : Aead::Kind::AesGcm, key);
    if (header)
    {
        result.hp = TlsDetail::expandLabel(sha384, secret, std::string(prefix) + "hp", length);
        if (cipher_ != 0x1303)
        {
            BCRYPT_KEY_HANDLE handle = nullptr;
            if (BCryptGenerateSymmetricKey(BCRYPT_AES_ECB_ALG_HANDLE, &handle, nullptr, 0, result.hp.data(),
                static_cast<ULONG>(length), 0) < 0)
                throw std::runtime_error("QUIC header protection initialization failed");
            result.header.reset(handle);
        }
    }
    return result;
}

bool Http3Flow::keys(Protection& protection, int direction, Epoch epoch)
{
    if (protection.aead)
        return true;
    if (!haveClient_ || !cipher_)
        return false;
    if (cipher_ < 0x1301 || cipher_ > 0x1303)
    {
        ++owner_.unsupported;
        finish(lastUs_, "The QUIC cipher suite is not supported.");
        return false;
    }
    const auto secrets = owner_.keys().find(random_);
    if (!secrets)
        return false;
    const auto& secret = epoch == Epoch::Early ? secrets->clientEarly : epoch == Epoch::Handshake ?
        (direction ? secrets->serverHandshake : secrets->clientHandshake) :
        (direction ? secrets->serverTraffic : secrets->clientTraffic);
    if (secret.empty())
        return false;
    if (secret.size() != (cipher_ == 0x1302 ? 48 : 32))
    {
        fail(lastUs_, "The exported QUIC traffic secret has an invalid length.");
        return false;
    }
    protection = protect(secret);
    return true;
}

bool Http3Flow::packet(const Packet& packet)
{
    // Accepted early data uses separate keys but shares stream offsets and packet numbers with 1-RTT.
    const bool early = packet.epoch == Epoch::Early;
    if (early && !earlyAccepted_.value_or(false))
        return earlyAccepted_.has_value();
    const bool shortHeader = packet.epoch == Epoch::Application;
    auto& side = sides_[packet.direction];
    auto& space = packet.epoch == Epoch::Handshake ? side.handshake : side.application;
    auto& current = early ? earlyKeys_ : space.current;
    if (!keys(current, packet.direction, packet.epoch))
        return false;
    const auto& bytes = packet.bytes;
    size_t offset = packet.numberOffset;
    if (shortHeader)
        for (const auto& [id, client] : ids_)
            if (client == (packet.direction == 0) && bytes.size() > id.size() &&
                std::equal(id.begin(), id.end(), bytes.begin() + 1,
                    [](char a, uint8_t b) { return static_cast<uint8_t>(a) == b; }))
                offset = 1 + id.size();
    if (offset > bytes.size() || bytes.size() - offset < 20)
    {
        failed_ = true;
        return true;
    }

    // Header protection uses the original traffic secret even when packet protection keys update.
    std::array<uint8_t, 64> mask{};
    const auto* sample = bytes.data() + offset + 4;
    if (cipher_ == 0x1303)
    {
        const uint32_t counter = sample[0] | (uint32_t{sample[1]} << 8) | (uint32_t{sample[2]} << 16) |
            (uint32_t{sample[3]} << 24);
        TlsDetail::chachaBlock(current.hp.data(), counter, sample + 4, mask.data());
    }
    else
    {
        ULONG written{};
        if (BCryptEncrypt(current.header.get(), const_cast<PUCHAR>(sample), 16, nullptr, nullptr, 0,
            mask.data(), 16, &written, 0) < 0)
            throw std::runtime_error("QUIC header protection failed");
    }
    const uint8_t first = bytes[0] ^ (mask[0] & (shortHeader ? 31 : 15));
    const size_t numberLength = (first & 3) + 1;
    std::vector<uint8_t> aad(bytes.begin(), bytes.begin() + offset + numberLength);
    aad[0] = first;
    uint64_t number = 0;
    for (size_t i = 0; i < numberLength; ++i)
    {
        aad[offset + i] ^= mask[i + 1];
        number = (number << 8) | aad[offset + i];
    }
    const uint64_t window = uint64_t{1} << (numberLength * 8);
    number |= space.expected & ~(window - 1);
    if (number + window / 2 <= space.expected && number + window <= MaximumOffset)
        number += window;
    else if (number > space.expected + window / 2 && number >= window)
        number -= window;
    if (number > MaximumOffset)
        return true;
    std::vector<uint8_t> plain;
    auto open = [&](const Protection& protection)
    {
        if (!protection.aead)
            return false;
        auto nonce = protection.iv;
        for (size_t i = 0; i < 8; ++i)
            nonce[11 - i] ^= static_cast<uint8_t>(number >> (8 * i));
        return protection.aead.open(nonce, aad, Bytes(bytes).subspan(aad.size()), plain);
    };
    const bool phase = (first & 4) != 0;
    bool valid = false;
    if (!shortHeader || phase == space.phase)
        valid = open(current);
    else if (number < space.phaseStart)
        valid = open(space.previous);
    else
    {
        const auto secret = TlsDetail::expandLabel(cipher_ == 0x1302, space.current.secret,
            version_ == 1 ? "quic ku" : "quicv2 ku", space.current.secret.size());
        auto next = protect(secret, false);
        if ((valid = open(next)))
        {
            next.header = std::move(space.current.header);
            next.hp = std::move(space.current.hp);
            space.previous = std::move(space.current);
            space.current = std::move(next);
            space.phase = phase;
            space.phaseStart = number;
        }
    }
    if (!valid)
    {
        failed_ = true;
        return true;
    }
    if (first & (shortHeader ? 0x18 : 0x0c))
    {
        fail(packet.timestampUs, "QUIC reserved header bits are invalid.");
        return true;
    }

    // Retransmitted packets do not repeat encoder instructions or complete an exchange twice.
    if (number < space.expected)
    {
        const auto age = space.expected - number - 1;
        if (age >= space.received.size() || space.received[static_cast<size_t>(age)])
            return true;
        space.received.set(static_cast<size_t>(age));
    }
    else
    {
        space.received <<= static_cast<size_t>(std::min<uint64_t>(number + 1 - space.expected, 4096));
        space.received.set(0);
        space.expected = number + 1;
    }
    opened_ = true;
    if (!frames(plain, packet.direction, packet.epoch, packet.timestampUs) && !done_)
        fail(packet.timestampUs, "QUIC stream data is invalid or exceeds the inspection limit.");

    // A resumed handshake can unblock earlier packets during either live delivery or a key-log retry.
    if (packet.epoch == Epoch::Handshake && generation_ == UINT64_MAX && !queue_.empty())
        tick(packet.timestampUs);
    return true;
}

void Http3Flow::feed(Bytes datagram, bool client, size_t cidLength, int64_t timestampUs, size_t budget)
{
    if (done_)
        return;
    lastUs_ = std::max(lastUs_, timestampUs);
    tick(timestampUs);
    for (size_t count = 0; !datagram.empty() && count < 32 && !done_; ++count)
    {
        // Ignore all-zero datagram padding left after the last long-header packet.
        if (count && !datagram[0] && std::ranges::all_of(datagram, [](uint8_t byte) { return byte == 0; }))
            break;
        Bytes bytes = datagram;
        size_t numberOffset = 1 + cidLength;
        auto epoch = Epoch::Application;
        if (datagram[0] & 128)
        {
            const auto header = quicHeader(datagram);
            if (!header || header->version != version_)
                break;
            bytes = header->packet;
            datagram = datagram.subspan(bytes.size());
            if (header->initial() || header->retry())
                continue;
            epoch = header->type == (version_ == 1 ? 2 : 3) ? Epoch::Handshake : Epoch::Early;
            if (epoch == Epoch::Early && !client)
                continue;
            numberOffset = header->numberOffset;
        }
        else
            datagram = {};
        Packet item{{bytes.begin(), bytes.end()}, numberOffset, client ? 0 : 1, epoch, timestampUs};
        if (!packet(item) && !done_)
        {
            if (item.bytes.size() + sizeof(Packet) > owner_.options().queueBytes -
                std::min(queued_, owner_.options().queueBytes))
            {
                finish(timestampUs, "QUIC secrets did not arrive before the ciphertext queue filled.");
                break;
            }
            queued_ += item.bytes.size() + sizeof(Packet);
            queue_.push_back(std::move(item));
        }
        if (!done_ && memory() > budget)
            fail(timestampUs, "The HTTP/3 inspection memory budget was reached.");
    }
}

void Http3Flow::tick(int64_t)
{
    if (done_ || queue_.empty())
        return;
    owner_.refreshKeys();
    if (generation_ == owner_.keys().generation())
        return;
    generation_ = owner_.keys().generation();
    auto pending = std::move(queue_);
    queue_.clear();
    queued_ = 0;
    for (auto& item : pending)
    {
        if (done_)
            break;
        if (!packet(item) && !done_)
        {
            queued_ += item.bytes.size() + sizeof(Packet);
            queue_.push_back(std::move(item));
        }
    }
}

bool Http3Flow::reassemble(Stream& stream, uint64_t offset, Bytes bytes, bool fin)
{
    if (offset > MaximumOffset || bytes.size() > MaximumOffset - offset)
        return false;
    const auto end = offset + bytes.size();
    if ((stream.finalSize && (end > *stream.finalSize || (fin && end != *stream.finalSize))) ||
        (fin && end < stream.highest))
        return false;
    if (fin)
        stream.finalSize = end;
    stream.highest = std::max(stream.highest, end);
    if (end <= stream.consumed)
        return true;
    if (offset < stream.consumed)
    {
        bytes = bytes.subspan(static_cast<size_t>(stream.consumed - offset));
        offset = stream.consumed;
    }
    if (end - stream.consumed > Limit || stream.fragments.size() >= 256)
        return false;
    for (const auto& [start, data] : stream.fragments)
    {
        const auto begin = std::max(start, offset), finish = std::min(start + data.size(), end);
        for (auto at = begin; at < finish; ++at)
            if (data[static_cast<size_t>(at - start)] != bytes[static_cast<size_t>(at - offset)])
                return false;
    }
    auto& fragment = stream.fragments[offset];
    if (bytes.size() > fragment.size())
        fragment.assign(bytes.begin(), bytes.end());
    while (!stream.fragments.empty())
    {
        auto found = stream.fragments.begin();
        if (found->first > stream.consumed)
            break;
        const auto& data = found->second;
        const auto skip = std::min<uint64_t>(data.size(), stream.consumed - found->first);
        if (data.size() - skip > Limit - stream.buffer.size())
            return false;
        stream.buffer.insert(stream.buffer.end(), data.begin() + static_cast<size_t>(skip), data.end());
        stream.consumed += data.size() - skip;
        stream.fragments.erase(found);
    }
    return stream.memory() <= Limit * 4;
}

bool Http3Flow::handshake(Stream& stream, int direction)
{
    size_t consumed = 0;
    while (stream.buffer.size() - consumed >= 4)
    {
        const Bytes bytes = Bytes(stream.buffer).subspan(consumed);
        const size_t length = be24(bytes, 1);
        if (length > Limit)
            return false;
        if (bytes.size() < length + 4)
            break;
        if (direction == 1 && bytes[0] == 8)
        {
            const auto message = bytes.subspan(4, length);
            if (earlyAccepted_.has_value() || message.size() < 2 || be16(message, 0) != message.size() - 2)
                return false;
            size_t offset = 2;
            bool alpn = false;
            bool early = false;
            while (offset < message.size())
            {
                if (message.size() - offset < 4)
                    return false;
                const auto type = be16(message, offset);
                const size_t size = be16(message, offset + 2);
                offset += 4;
                if (size > message.size() - offset)
                    return false;
                const auto value = message.subspan(offset, size);
                offset += size;
                if (type == 42)
                {
                    if (early || !value.empty())
                        return false;
                    early = true;
                }
                else if (type == 16)
                {
                    if (alpn || value.size() < 3 || be16(value, 0) != value.size() - 2 ||
                        value[2] != value.size() - 3)
                        return false;
                    const auto name = value.subspan(3);
                    alpn = true;
                    selected_ = std::string_view(reinterpret_cast<const char*>(name.data()), name.size()) == "h3";
                }
            }
            earlyAccepted_ = early;
            generation_ = UINT64_MAX;
            if (!selected_)
            {
                offered_ = false;
                finish(lastUs_);
                return true;
            }
        }
        consumed += length + 4;
    }
    stream.buffer.erase(stream.buffer.begin(), stream.buffer.begin() + consumed);
    return true;
}

bool Http3Flow::frames(Bytes bytes, int direction, Epoch epoch, int64_t timestampUs)
{
    size_t offset = 0, count = 0;
    auto read = [&](uint64_t& value) { return quicInteger(bytes, offset, value); };
    while (offset < bytes.size() && !done_)
    {
        uint64_t type{}, a{}, b{}, c{}, d{};
        if (++count > 8192 || !read(type))
            return false;
        if (epoch == Epoch::Handshake && type != 0 && type != 1 && type != 2 && type != 3 && type != 6 && type != 0x1c)
            return false;
        if (epoch == Epoch::Early && (type == 2 || type == 3 || type == 6 || type == 7 ||
            type == 0x19 || type == 0x1b || type == 0x1e))
            return false;
        if (type == 0 || type == 1 || type == 0x1e)
            continue;
        if (type == 2 || type == 3)
        {
            if (!read(a) || !read(b) || !read(c) || !read(d) || c > 256 || d > a)
                return false;
            a -= d;
            for (uint64_t i = 0; i < c; ++i)
            {
                if (!read(b) || !read(d) || b + 2 > a || d > a - b - 2)
                    return false;
                a -= b + 2 + d;
            }
            if (type == 3 && (!read(a) || !read(b) || !read(c)))
                return false;
        }
        else if (type == 6)
        {
            if (!read(a) || !read(b) || b > bytes.size() - offset)
                return false;
            if (epoch == Epoch::Handshake && (!reassemble(sides_[direction].crypto, a, bytes.subspan(offset,
                static_cast<size_t>(b)), false) || !handshake(sides_[direction].crypto, direction)))
                return false;
            offset += static_cast<size_t>(b);
        }
        else if (type >= 8 && type <= 15)
        {
            if (epoch == Epoch::Handshake || !read(a) || ((type & 4) && !read(b)))
                return false;
            c = bytes.size() - offset;
            if ((type & 2) && !read(c))
                return false;
            if (c > bytes.size() - offset || ((a & 2) && static_cast<int>(a & 1) != direction) || (a & 3) == 1)
                return false;
            auto& streams = sides_[direction].streams;
            if (retired(a))
            {
                offset += static_cast<size_t>(c);
                continue;
            }
            if (!streams.contains(a) && streams.size() >= MaximumStreams)
                return false;
            auto& stream = streams[a];
            if (!stream.firstUs)
                stream.firstUs = timestampUs;
            if (epoch == Epoch::Early && b == 0 && c)
                stream.early = true;
            stream.lastUs = timestampUs;
            if (!reassemble(stream, b, bytes.subspan(offset, static_cast<size_t>(c)), (type & 1) != 0))
                return false;
            offset += static_cast<size_t>(c);
        }
        else if (type == 4 || type == 5)
        {
            if (!read(a) || !read(b) || (type == 4 && !read(c)))
                return false;
            if (type == 4)
            {
                if (retired(a))
                    continue;
                auto& streams = sides_[direction].streams;
                if (!streams.contains(a) && streams.size() >= MaximumStreams)
                    return false;
                auto& stream = streams[a];
                if (c < stream.highest || (stream.finalSize && *stream.finalSize != c))
                    return false;
                stream.ended = true;
                stream.finalSize = c;
                stream.buffer.clear();
                stream.fragments.clear();
                end(stream.pushKey.value_or(a), direction, timestampUs,
                    "The QUIC stream was reset (error " + std::to_string(b) + ").");
                if (a & 2)
                    retire(a);
            }
        }
        else if (type == 7 || type == 0x30 || type == 0x31)
        {
            a = bytes.size() - offset;
            if (type != 0x30 && !read(a))
                return false;
            if (a > bytes.size() - offset)
                return false;
            offset += static_cast<size_t>(a);
        }
        else if (type == 0x18)
        {
            if (!read(a) || !read(b) || b > a || offset == bytes.size())
                return false;
            const size_t length = bytes[offset++];
            if (!length || length > 20 || length + 16 > bytes.size() - offset)
                return false;
            const std::pair id{std::string(reinterpret_cast<const char*>(bytes.data() + offset), length),
                direction == 1};
            if (std::ranges::find(ids_, id) == ids_.end())
            {
                if (ids_.size() >= 64)
                    return false;
                ids_.push_back(id);
            }
            offset += length + 16;
        }
        else if (type == 0x1a || type == 0x1b)
        {
            if (bytes.size() - offset < 8)
                return false;
            offset += 8;
        }
        else if (type == 0x1c || type == 0x1d)
        {
            if (!read(a) || (type == 0x1c && !read(b)) || !read(c) || c > bytes.size() - offset)
                return false;
            if (!process(timestampUs))
                return false;
            finish(timestampUs, a && a != 0x100 ? "QUIC closed with error " + std::to_string(a) + "." : "");
            return true;
        }
        else if (type == 0x10 || (type >= 0x12 && type <= 0x14) || type == 0x16 || type == 0x17 || type == 0x19)
        {
            if (!read(a))
                return false;
        }
        else if (type == 0x11 || type == 0x15)
        {
            if (!read(a) || !read(b))
                return false;
        }
        else
            return false;
    }
    return done_ || process(timestampUs);
}

bool Http3Flow::settings(Bytes bytes, int direction)
{
    auto& side = sides_[direction];
    if (side.settings)
        return false;
    size_t offset = 0;
    std::set<uint64_t> seen;
    uint64_t capacity = 0;
    while (offset < bytes.size())
    {
        uint64_t id{}, value{};
        if (!quicInteger(bytes, offset, id) || !quicInteger(bytes, offset, value) ||
            !seen.insert(id).second || (id >= 2 && id <= 5) || seen.size() > 256)
            return false;
        if (id == 1)
            capacity = value;
    }
    side.settings = true;
    return sides_[1 - direction].qpack.configure(capacity);
}

Http3Flow::Request* Http3Flow::request(uint64_t key, int64_t timestampUs)
{
    if (const auto found = requests_.find(key); found != requests_.end())
        return &found->second;
    if (requests_.size() >= MaximumStreams)
        return nullptr;
    auto& value = requests_[key];
    value.exchange = base_;
    value.exchange.sequence = sequence_++;
    value.exchange.startedUs = timestampUs;
    if ((key & 3) == 1)
        value.exchange.note = "HTTP/3 server push.";
    return &value;
}

bool Http3Flow::headers(Stream& stream, uint64_t id, int direction)
{
    // A promise carries request fields encoded with the server's QPACK table on the parent response stream.
    Bytes block = stream.block;
    auto key = stream.pushKey.value_or(id);
    const bool promise = stream.frameType == 5;
    const bool response = direction && !promise;
    const bool trailers = stream.headers && !promise;
    if (promise)
    {
        size_t offset = 0;
        uint64_t pushId{};
        if (!quicInteger(block, offset, pushId))
            return false;
        key = (pushId << 2) | 1;
        block = block.subspan(offset);
    }
    if (!sides_[1 - direction].settings && !block.empty() && block[0])
    {
        stream.blocked = true;
        return true;
    }
    std::vector<QpackDecoder::Field> fields;
    const auto result = sides_[direction].qpack.decode(block, fields, stream.required);
    if (result == QpackDecoder::Result::Invalid)
        return false;
    stream.blocked = result == QpackDecoder::Result::Blocked;
    if (stream.blocked)
        return true;
    stream.block.clear();
    stream.required.reset();
    if (promise && retired(key))
        return true;
    auto* message = request(key, stream.firstUs);
    if (!message)
        return false;
    if (promise && message->started)
        return true;
    auto& exchange = message->exchange;

    // Validate pseudo-fields before publishing a request or adding redacted regular headers.
    std::set<std::string> pseudo;
    std::string method, scheme, authority, path, text, contentType;
    bool regular = false;
    int status = 0;
    for (const auto& [name, value] : fields)
    {
        const auto token = std::string_view(name).substr(!name.empty() && name[0] == ':' ? 1 : 0);
        if (token.empty() || std::ranges::any_of(token, [](unsigned char c)
            { return std::string_view("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz").find(c) ==
                std::string_view::npos; }) ||
            value.find_first_of("\r\n") != std::string::npos || value.find('\0') != std::string::npos)
            return false;
        if (name[0] == ':')
        {
            if (trailers || regular || !pseudo.insert(name).second)
                return false;
            if (!response && name == ":method") method = value;
            else if (!response && name == ":scheme") scheme = value;
            else if (!response && name == ":authority") authority = value;
            else if (!response && name == ":path") path = value;
            else if (!response && name == ":protocol") {}
            else if (response && name == ":status")
            {
                const auto parsed = std::from_chars(value.data(), value.data() + value.size(), status);
                if (value.size() != 3 || parsed.ec != std::errc{} || status < 100 || status > 599)
                    return false;
            }
            else
                return false;
        }
        else
        {
            regular = true;
            HttpSpyDetail::addHeader(text, name, value, owner_.options());
            if (name == "content-type")
                contentType = value.substr(0, 256);
            if (name == "host" && authority.empty())
                authority = value;
        }
    }
    if (!trailers)
    {
        if (response)
        {
            if (!status || status == 101)
                return false;
            if (status < 200)
                return true;
            exchange.status = status;
            exchange.responseStartUs = stream.blockUs;
            exchange.contentType = contentType;
        }
        else
        {
            if (method.empty() || (method != "CONNECT" && (scheme.empty() || path.empty())) ||
                (method == "CONNECT" && authority.empty()))
                return false;
            message->started = true;
            exchange.startedUs = promise ? stream.blockUs : stream.firstUs;
            if (!promise && stream.early)
                exchange.note = "Request began in accepted QUIC 0-RTT data.";
            exchange.method = method;
            exchange.target = path.empty() ? authority : path;
            if (!scheme.empty())
                exchange.scheme = scheme;
            if (!authority.empty())
                exchange.host = authority;
        }
    }
    else
        stream.trailers = true;
    auto& output = response ? exchange.responseHeaders : exchange.requestHeaders;
    if (text.size() > Limit - output.size())
        return false;
    output += text;
    if (promise)
        end(key, 0, stream.blockUs, message->canceled ? CanceledPush : "");
    else
        stream.headers = true;
    return true;
}

bool Http3Flow::stream(Stream& stream, uint64_t id, int direction)
{
    if (stream.ended)
        return true;
    auto& side = sides_[direction];
    auto consume = [&](size_t bytes) { stream.buffer.erase(stream.buffer.begin(), stream.buffer.begin() + bytes); };
    if (stream.type == UINT64_MAX)
    {
        stream.type = UINT64_MAX - 1;
        if (id & 2)
        {
            size_t offset = 0;
            if (!quicInteger(stream.buffer, offset, stream.type))
            {
                stream.type = UINT64_MAX;
                return true;
            }
            consume(offset);
            auto* slot = stream.type == 0 ? &side.control : stream.type == 2 ? &side.encoder :
                stream.type == 3 ? &side.decoder : nullptr;
            if (slot)
            {
                if (*slot && **slot != id)
                    return false;
                *slot = id;
            }
        }
    }
    if (stream.type == 2)
    {
        if (!sides_[1 - direction].settings)
            return true;
        const bool valid = side.qpack.feed(stream.buffer, [&]
        {
            // Unblock a section before later instructions can evict the entries it references.
            for (auto& [waitingId, waiting] : side.streams)
                if (waiting.blocked && !headers(waiting, waitingId, direction))
                    return false;
            return true;
        });
        stream.buffer.clear();
        return valid && !stream.finalSize;
    }
    if (stream.type == 1 && !stream.pushKey)
    {
        if (direction != 1)
            return false;
        size_t offset = 0;
        uint64_t pushId{};
        if (!quicInteger(stream.buffer, offset, pushId))
            return !stream.finalSize || stream.consumed < *stream.finalSize;
        consume(offset);
        // Client request IDs end in 00. Use 01 for the exchange shared by a promise and its push stream.
        stream.pushKey = (pushId << 2) | 1;
        if (!retired(*stream.pushKey))
        {
            auto* pushed = request(*stream.pushKey, stream.firstUs);
            if (!pushed || pushed->pushStream)
                return false;
            if (pushed->canceled)
            {
                retire(id);
                return true;
            }
            pushed->pushStream = id;
        }
    }
    if (stream.pushKey && retired(*stream.pushKey))
    {
        retire(id);
        return true;
    }
    if ((id & 2) && stream.type > 1)
    {
        stream.buffer.clear();
        if (stream.type > 3 && stream.finalSize && stream.consumed == *stream.finalSize)
            retire(id);
        return stream.type != 3 || !stream.finalSize;
    }
    if (stream.blocked)
    {
        if (!headers(stream, id, direction))
            return false;
        if (stream.blocked)
            return true;
    }
    for (size_t count = 0; !stream.buffer.empty() && count < 8192; ++count)
    {
        if (!stream.inFrame)
        {
            size_t offset = 0;
            if (!quicInteger(stream.buffer, offset, stream.frameType) ||
                !quicInteger(stream.buffer, offset, stream.remaining))
                break;
            consume(offset);
            stream.inFrame = true;
            stream.blockUs = stream.lastUs;
            if (stream.frameType == 2 || stream.frameType == 6 || stream.frameType == 8 || stream.frameType == 9)
                return false;
            if (stream.type == 0)
            {
                if ((!side.settings && stream.frameType != 4) || stream.frameType == 0 || stream.frameType == 1 ||
                    stream.frameType == 5)
                    return false;
            }
            else if (stream.frameType == 3 || stream.frameType == 4 || stream.frameType == 7 ||
                stream.frameType == 0xd || (stream.frameType == 5 && (!direction || stream.pushKey)) ||
                (stream.frameType == 0 && (!stream.headers || stream.trailers)))
                return false;
            if ((stream.frameType == 1 || stream.frameType == 3 || stream.frameType == 4 ||
                stream.frameType == 5) && stream.remaining > Limit)
                return false;
        }
        const auto take = static_cast<size_t>(std::min<uint64_t>(stream.remaining, stream.buffer.size()));
        if (stream.frameType == 1 || stream.frameType == 3 || stream.frameType == 4 || stream.frameType == 5)
            stream.block.insert(stream.block.end(), stream.buffer.begin(), stream.buffer.begin() + take);
        else if (stream.frameType == 0)
        {
            auto found = requests_.find(stream.pushKey.value_or(id));
            if (found == requests_.end())
                return false;
            auto& exchange = found->second.exchange;
            HttpSpyDetail::addBody(direction ? exchange.responseBody : exchange.requestBody,
                direction ? exchange.responseBytes : exchange.requestBytes, Bytes(stream.buffer).first(take),
                owner_.options().bodyBytes);
        }
        consume(take);
        stream.remaining -= take;
        if (stream.remaining)
            break;
        stream.inFrame = false;
        if (stream.frameType == 1 || stream.frameType == 5)
        {
            if (!headers(stream, id, direction))
                return false;
            if (stream.blocked)
                break;
        }
        else if (stream.frameType == 4)
        {
            if (!settings(stream.block, direction))
                return false;
            stream.block.clear();
        }
        else if (stream.frameType == 3)
        {
            size_t offset = 0;
            uint64_t pushId{};
            if (!quicInteger(stream.block, offset, pushId) || offset != stream.block.size())
                return false;
            const auto key = (pushId << 2) | 1;
            if (!retired(key))
            {
                // The control stream may deliver the cancellation before the parent delivers its promise.
                auto* pushed = request(key, stream.blockUs);
                if (!pushed)
                    return false;
                pushed->canceled = true;
                if (pushed->pushStream)
                    retire(*pushed->pushStream);
                if (pushed->started)
                    end(key, 1, stream.blockUs, CanceledPush);
            }
            stream.block.clear();
        }
    }
    if (stream.finalSize && *stream.finalSize == stream.consumed && !stream.blocked)
    {
        if (stream.type == 0 || stream.inFrame || !stream.buffer.empty() || !stream.headers)
            return false;
        stream.ended = true;
        end(stream.pushKey.value_or(id), direction, stream.lastUs);
        if (stream.pushKey)
            retire(id);
    }
    return true;
}

bool Http3Flow::process(int64_t)
{
    if (!selected_)
        return true;

    // Settings can precede an encoder stream in the other direction; inserts then unblock headers.
    for (int pass = 0; pass < 3; ++pass)
        for (int direction = 0; direction < 2; ++direction)
            for (auto& [id, value] : sides_[direction].streams)
                if (!retired(id) && !stream(value, id, direction))
                    return false;
    for (auto& side : sides_)
        std::erase_if(side.streams, [&](const auto& item) { return retired(item.first); });
    return std::ranges::all_of(retired_, [](const auto& ranges) { return ranges.size() <= MaximumStreams; });
}

bool Http3Flow::retired(uint64_t id) const
{
    const auto& ranges = retired_[id & 3];
    const auto number = id >> 2;
    auto found = ranges.upper_bound(number);
    return found != ranges.begin() && std::prev(found)->second >= number;
}

void Http3Flow::retire(uint64_t id)
{
    auto& ranges = retired_[id & 3];
    const auto number = id >> 2;
    uint64_t first = number, last = number;
    auto next = ranges.upper_bound(number);
    if (next != ranges.begin())
    {
        const auto previous = std::prev(next);
        if (previous->second + 1 >= number)
        {
            first = previous->first;
            last = std::max(last, previous->second);
            ranges.erase(previous);
        }
    }
    if (next != ranges.end() && last + 1 >= next->first)
    {
        last = next->second;
        ranges.erase(next);
    }
    ranges.emplace(first, last);
}

void Http3Flow::end(uint64_t id, int direction, int64_t timestampUs, std::string_view note)
{
    const auto found = requests_.find(id);
    if (found == requests_.end())
    {
        if (!note.empty())
            retire(id);
        return;
    }
    auto& request = found->second;
    auto& exchange = request.exchange;
    if (direction)
    {
        request.responseDone = true;
        exchange.endedUs = timestampUs;
    }
    else
    {
        request.requestDone = true;
        exchange.requestEndUs = timestampUs;
    }
    if (!note.empty() || (request.started && request.requestDone && request.responseDone))
    {
        exchange.state = note.empty() ? "complete" : "partial";
        if (!note.empty())
            exchange.note += (exchange.note.empty() ? "" : " ") + std::string(note);
        exchange.endedUs = std::max(exchange.endedUs, timestampUs);
        if (request.started)
        {
            owner_.emit(std::move(exchange));
            emitted_ = true;
        }
        requests_.erase(found);
        retire(id);
    }
    else if (request.started && request.requestDone && !exchange.responseStartUs)
    {
        auto snapshot = exchange;
        snapshot.state = "pending";
        owner_.emit(std::move(snapshot));
        emitted_ = true;
    }
}

void Http3Flow::fail(int64_t timestampUs, std::string_view note)
{
    failed_ = true;
    finish(timestampUs, note);
}

void Http3Flow::finish(int64_t timestampUs, std::string_view note)
{
    if (done_)
        return;
    done_ = true;
    for (auto& [id, request] : requests_)
        if (request.started)
        {
            auto& exchange = request.exchange;
            exchange.endedUs = timestampUs;
            exchange.state = "partial";
            if (!exchange.note.empty())
                exchange.note += ' ';
            exchange.note += note.empty() ? "HTTP/3 stream data or QPACK instructions are missing from the capture." :
                std::string(note);
            owner_.emit(std::move(exchange));
            emitted_ = true;
        }
    if (emitted_)
        ++owner_.decoded;
    if (failed_)
        ++owner_.failed;
    if (!emitted_ && (offered_ || selected_))
    {
        if (waiting() || !opened_)
            ++owner_.withoutSecrets;
        base_.state = "encrypted";
        base_.endedUs = timestampUs;
        base_.note = !note.empty() ? std::string(note) : failed_ ? "QUIC packet authentication failed." :
            waiting() || !opened_ ? "The application did not export the QUIC traffic secrets needed to decode "
                "this connection." : "The capture ended before an HTTP/3 request could be decoded.";
        owner_.emit(std::move(base_));
    }
    queue_.clear();
    queued_ = 0;
    requests_.clear();
    for (auto& side : sides_)
        side = {};
}

size_t Http3Flow::Stream::memory() const
{
    size_t result = sizeof(*this) + buffer.capacity() + block.capacity();
    for (const auto& [offset, data] : fragments)
        result += data.capacity() + 64;
    return result;
}

size_t Http3Flow::memory() const
{
    size_t result = sizeof(*this) + base_.memory() + queued_ + 4096;
    for (const auto& ranges : retired_)
        result += ranges.size() * 64;
    for (const auto& side : sides_)
    {
        result += side.crypto.memory() + side.qpack.memory();
        for (const auto& [id, stream] : side.streams)
            result += stream.memory() + 64;
    }
    for (const auto& [id, request] : requests_)
        result += request.exchange.memory() + 64;
    for (const auto& [id, direction] : ids_)
        result += id.capacity() + 64;
    return result;
}
}

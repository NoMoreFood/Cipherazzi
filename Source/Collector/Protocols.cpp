#include "Protocols.h"
#include "Vpn.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <sstream>
#include <tuple>
#include <utility>

namespace Cipherazzi
{
static std::string ssh1Cipher(unsigned id)
{
    static constexpr const char* names[]{"None", "IDEA", "DES", "3DES", "TSS", "RC4", "Blowfish"};
    return id < std::size(names) ? std::string(names[id]) : "Cipher " + std::to_string(id);
}

static bool ssh1KeyPacket(Bytes payload, SshMessage& message)
{
    // Validate the bit-counted integers and skip the cookie and encrypted session key.
    size_t cursor = 0;
    auto integer = [&](uint32_t expected = 0)
    {
        if (cursor + 2 > payload.size())
            return false;
        const auto bits = be16(payload, cursor);
        cursor += 2;
        const size_t size = (bits + 7) / 8;
        if (!bits || (expected && bits != expected) || cursor + size > payload.size() ||
            std::bit_width(payload[cursor]) != (bits - 1) % 8 + 1)
            return false;
        cursor += size;
        return true;
    };
    message.legacy = true;
    if (payload[0] == 3 && payload.size() >= 17)
    {
        message.type = SshMessage::Type::SessionKey1;
        message.cipher = payload[1];
        cursor = 10;
        return message.cipher < 32 && integer() && cursor + 4 == payload.size();
    }
    if (payload[0] != 2 || payload.size() < 41)
        return false;
    message.type = SshMessage::Type::PublicKey1;
    cursor = 9;
    for (auto* bits : {&message.serverBits, &message.hostBits})
    {
        if (cursor + 4 > payload.size())
            return false;
        *bits = be32(payload, cursor);
        cursor += 4;
        if (!*bits || !integer() || !integer(*bits))
            return false;
    }
    if (cursor + 12 != payload.size())
        return false;
    message.cipherMask = be32(payload, cursor + 4);
    message.authenticationMask = be32(payload, cursor + 8);
    return true;
}

bool SshStream::feed(Bytes bytes, const Sink& sink)
{
    if (finished_)
        return true;

    // Release pre-banner and packet storage as soon as this direction is done.
    auto finish = [&]
    {
        finished_ = true;
        std::vector<uint8_t>().swap(buffer_);
        return true;
    };
    auto bannerByte = [](uint8_t value) { return value == '\r' || (value >= 32 && value <= 126); };
    if (!identified_ && buffer_.empty() && !bytes.empty() && bytes[0] != '\n' && !bannerByte(bytes[0]))
        return finish();
    if (buffer_.size() + bytes.size() > 131072)
    {
        limited_ = true;
        return false;
    }
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());
    size_t consumed = 0;

    // Accept bounded printable pre-banner lines; binary protocols leave this parser immediately.
    while (!identified_)
    {
        const auto start = buffer_.begin() + consumed;
        const auto end = std::find(start, buffer_.end(), '\n');
        const size_t length = static_cast<size_t>(end - start);
        if (!std::all_of(start, end, bannerByte) || length > 254 || scanned_ + length > 8192)
            return finish();
        if (end == buffer_.end())
            break;
        std::string line(start, end);
        if (line.ends_with('\r'))
            line.pop_back();
        consumed += length + 1;
        scanned_ += length + 1;
        if (!line.starts_with("SSH-"))
            continue;
        const auto delimiter = line.find('-', 4);
        const auto version = std::string_view(line).substr(4, delimiter - 4);
        if (delimiter == line.npos || delimiter + 1 == line.size() || line.contains('\r'))
            return finish();
        if (version.starts_with("1.") && version != "1.99" && version.size() >= 3 && version.size() <= 4 &&
            version.find_first_not_of("0123456789", 2) == version.npos)
            legacy_ = true;
        else if (version != "2.0" && version != "1.99")
            return finish();
        identified_ = true;
        SshMessage message;
        message.type = SshMessage::Type::Banner;
        message.legacy = legacy_;
        message.banner = std::move(line);
        sink(message);
    }

    // SSH 1.x counts the type and checksum in the length and pads before the message.
    if (identified_ && legacy_ && buffer_.size() - consumed >= 4)
    {
        const auto pending = Bytes(buffer_).subspan(consumed);
        const size_t length = be32(pending, 0);
        if (length < 5 || length > 65536)
            return false;
        const size_t padding = 8 - length % 8;
        if (pending.size() >= 4 + padding + length)
        {
            const auto body = pending.subspan(4, padding + length - 4);
            SshMessage message;
            if (crc32Update(0, body) != be32(pending, 4 + body.size()) ||
                !ssh1KeyPacket(body.subspan(padding), message))
                return false;
            sink(message);
            return finish();
        }
    }

    // Initial SSH packets are unencrypted and aligned to eight bytes; stop at each direction's NEWKEYS.
    while (identified_ && !legacy_ && buffer_.size() - consumed >= 5)
    {
        const auto pending = Bytes(buffer_).subspan(consumed);
        const size_t length = be32(pending, 0);
        const size_t padding = pending[4];
        if (length < 12 || length > 65536 || (length + 4) % 8 || padding < 4 || padding + 2 > length)
            return false;
        if (pending.size() < length + 4)
            break;
        const auto payload = pending.subspan(5, length - padding - 1);
        const bool speculative = std::exchange(guessNext_, false);
        if (payload[0] == 20)
        {
            if (kexInit_ || payload.size() < 22)
                return false;
            SshMessage message;
            message.type = SshMessage::Type::KexInit;
            size_t offset = 17;
            for (size_t index = 0; index < message.algorithms.size(); ++index)
            {
                if (offset + 4 > payload.size())
                    return false;
                const size_t size = be32(payload, offset);
                offset += 4;
                if (size > 8192 || size > payload.size() - offset || (index < 8 && !size))
                    return false;
                const auto names = payload.subspan(offset, size);
                if (std::ranges::any_of(names, [](uint8_t value) { return value < 33 || value > 126; }))
                    return false;
                auto& value = message.algorithms[index];
                value.assign(names.begin(), names.end());
                if (value.starts_with(',') || value.ends_with(',') || value.contains(",,"))
                    return false;
                offset += size;
            }
            if (offset + 5 != payload.size() || payload[offset] > 1 || be32(payload, offset + 1))
                return false;
            kexInit_ = true;
            guessNext_ = payload[offset] != 0;
            message.speculative = guessNext_;
            sink(message);
        }
        else if (!speculative && payload[0] == 21)
        {
            if (!kexInit_ || payload.size() != 1)
                return false;
            SshMessage message;
            message.type = SshMessage::Type::NewKeys;
            sink(message);
            return finish();
        }
        else if (kexInit_ && (payload[0] == 31 || payload[0] == 33))
        {
            SshMessage message;
            message.type = SshMessage::Type::KeyReply;
            message.reply = payload;
            message.speculative = speculative;
            sink(message);
        }
        else if (payload[0] == 1)
            return finish();
        consumed += length + 4;
    }
    buffer_.erase(buffer_.begin(), buffer_.begin() + consumed);
    return true;
}

namespace ProtocolsDetail
{
// Records the server's host key, and any host certificate, from its key exchange reply. The key must be of
// the negotiated type and the reply must be complete; nothing here establishes that the key is trusted.
void applyHostKey(Observation::Ssh& ssh, Bytes reply)
{
    const auto& exchange = ssh.selected[0];
    const bool groupExchange = exchange.starts_with("diffie-hellman-group-exchange-");
    const bool knownExchange = groupExchange || exchange.starts_with("diffie-hellman-group14-") ||
        exchange.starts_with("diffie-hellman-group16-") || exchange.starts_with("diffie-hellman-group18-") ||
        exchange.starts_with("curve25519-") || exchange.starts_with("ecdh-sha2-") ||
        exchange.starts_with("sntrup761x25519-") || exchange.starts_with("mlkem768x25519-");
    if (!knownExchange || reply.empty() || reply[0] != (groupExchange ? 33 : 31))
        return;
    auto takeString = [](Bytes& source, Bytes& value)
    {
        if (source.size() < 4)
            return false;
        const auto size = be32(source, 0);
        if (size > source.size() - 4)
            return false;
        value = source.subspan(4, size);
        source = source.subspan(4 + size);
        return true;
    };
    auto text = [](Bytes value) { return std::string(reinterpret_cast<const char*>(value.data()), value.size()); };
    auto remaining = reply.subspan(1);
    Bytes host, ephemeral, signature;
    if (!takeString(remaining, host) || host.empty() || host.size() > 65536 ||
        !takeString(remaining, ephemeral) || ephemeral.empty() ||
        !takeString(remaining, signature) || !remaining.empty())
        return;
    auto keyFields = host;
    Bytes keyType, keyValue, extra;
    if (!takeString(keyFields, keyType))
        return;
    const auto type = text(keyType);
    constexpr std::string_view certificateSuffix = "-cert-v01@openssh.com";
    const bool certificate = type.ends_with(certificateSuffix);
    const auto plainType = certificate ? type.substr(0, type.size() - certificateSuffix.size()) : type;
    const auto& negotiated = ssh.selected[1];
    const auto signatureAlgorithm = certificate && negotiated.ends_with(certificateSuffix) ?
        negotiated.substr(0, negotiated.size() - certificateSuffix.size()) : negotiated;
    if (type != negotiated && !(plainType == "ssh-rsa" &&
        certificate == negotiated.ends_with(certificateSuffix) &&
        (signatureAlgorithm == "rsa-sha2-256" || signatureAlgorithm == "rsa-sha2-512")))
        return;
    if (certificate && !takeString(keyFields, extra))
        return;
    const auto publicFields = keyFields;
    if (!takeString(keyFields, keyValue))
        return;
    int bits = 0;
    if (plainType == "ssh-ed25519" && keyValue.size() == 32)
        bits = 256;
    else if (plainType == "ssh-rsa" && !keyValue.empty() && !(keyValue[0] & 0x80) &&
        takeString(keyFields, extra) && !extra.empty() && !(extra[0] & 0x80))
    {
        while (!extra.empty() && extra[0] == 0)
            extra = extra.subspan(1);
        if (!extra.empty())
        {
            auto leading = extra[0];
            bits = static_cast<int>((extra.size() - 1) * 8);
            while (leading)
            {
                ++bits;
                leading >>= 1;
            }
        }
    }
    else if (plainType.starts_with("ecdsa-sha2-") && plainType == "ecdsa-sha2-" + text(keyValue) &&
        takeString(keyFields, extra) && !extra.empty() && extra[0] == 4)
    {
        const auto curve = text(keyValue);
        bits = curve == "nistp256" && extra.size() == 65 ? 256 :
            curve == "nistp384" && extra.size() == 97 ? 384 :
            curve == "nistp521" && extra.size() == 133 ? 521 : 0;
    }
    if (!bits || (!certificate && !keyFields.empty()))
        return;

    // Inventory certificate identity and CA provenance without asserting validity or host trust.
    std::string certificateJson;
    std::vector<uint8_t> plainKey;
    if (certificate)
    {
        const auto keyLength = publicFields.size() - keyFields.size();
        plainKey = {0, 0, 0, static_cast<uint8_t>(plainType.size())};
        plainKey.insert(plainKey.end(), plainType.begin(), plainType.end());
        plainKey.insert(plainKey.end(), publicFields.begin(), publicFields.begin() + keyLength);
        if (keyFields.size() < 12)
            return;
        auto number64 = [](Bytes source, size_t offset)
        {
            return (static_cast<uint64_t>(be32(source, offset)) << 32) | be32(source, offset + 4);
        };
        const auto serial = number64(keyFields, 0);
        const auto usage = be32(keyFields, 8);
        keyFields = keyFields.subspan(12);
        Bytes keyId, principals, critical, extensions, reserved, authority, certificateSignature;
        if ((usage != 1 && usage != 2) || !takeString(keyFields, keyId) || keyId.size() > 4096 ||
            !takeString(keyFields, principals) || keyFields.size() < 16)
            return;
        const auto validAfter = number64(keyFields, 0), validBefore = number64(keyFields, 8);
        keyFields = keyFields.subspan(16);
        if (!takeString(keyFields, critical) || !takeString(keyFields, extensions) ||
            !takeString(keyFields, reserved) || !takeString(keyFields, authority) || authority.empty() ||
            !takeString(keyFields, certificateSignature) || !keyFields.empty())
            return;
        Json details{{"serial", serial}, {"type", usage == 2 ? "Host" : "User"},
            {"key_id", text(keyId)}, {"valid_after", validAfter}, {"valid_before", validBefore},
            {"sha256", sha256(host)}, {"authority_sha256", sha256(authority)},
            {"trust", "Not verified"}, {"principals", Json::array()}};
        while (!principals.empty())
        {
            Bytes principal;
            if (details["principals"].size() >= 256 || !takeString(principals, principal) ||
                principal.empty() || principal.size() > 4096)
                return;
            details["principals"].push_back(text(principal));
        }
        for (auto item : {std::pair{"critical_options", critical}, std::pair{"extensions", extensions}})
        {
            auto& names = details[item.first] = Json::array();
            std::string previous;
            while (!item.second.empty())
            {
                Bytes name, value;
                if (names.size() >= 256 || !takeString(item.second, name) || name.empty() || name.size() > 4096 ||
                    !takeString(item.second, value) || (!previous.empty() && text(name) <= previous))
                    return;
                previous = text(name);
                names.push_back(previous);
            }
        }
        Bytes authorityType, signingType, signingValue;
        if (!takeString(authority, authorityType) || authority.empty() ||
            text(authorityType).contains("-cert-") ||
            !takeString(certificateSignature, signingType) ||
            !takeString(certificateSignature, signingValue) || signingValue.empty() || !certificateSignature.empty())
            return;
        details["authority_key_type"] = text(authorityType);
        details["signature_algorithm"] = text(signingType);
        certificateJson = details.dump(true);
    }
    Bytes signatureType, signatureValue;
    if (!takeString(signature, signatureType) || !takeString(signature, signatureValue) ||
        signatureValue.empty() || !signature.empty() || text(signatureType) != signatureAlgorithm)
        return;
    ssh.hostKeyType = type;
    ssh.hostKeyBits = bits;
    ssh.hostKeySha256 = sha256(certificate ? Bytes(plainKey) : host);
    ssh.exchangeSignature = text(signatureType);
    ssh.hostCertificate = std::move(certificateJson);
}
}
using namespace ProtocolsDetail;

void applySsh(Observation& observation, int peer, const SshMessage& message)
{
    if (message.legacy)
        observation.protocol = Observation::Protocol::Ssh1;
    else if (observation.protocol != Observation::Protocol::Ssh1)
        observation.protocol = Observation::Protocol::Ssh;
    if (!observation.ssh)
        observation.ssh = std::make_shared<Observation::Ssh>();
    else if (observation.ssh.use_count() != 1)
        observation.ssh = std::make_shared<Observation::Ssh>(*observation.ssh);
    auto& ssh = *observation.ssh;
    ssh.observed = true;
    auto& side = ssh.peers[peer];
    if (message.type == SshMessage::Type::Banner)
        side.banner = message.banner;
    else if (message.type == SshMessage::Type::PublicKey1 && (!ssh.rolesKnown || peer == 1))
    {
        ssh.serverKeyBits = message.serverBits;
        ssh.hostKeyBits = static_cast<int>(message.hostBits);
        ssh.cipherMask = message.cipherMask;
        ssh.authenticationMask = message.authenticationMask;
    }
    else if (message.type == SshMessage::Type::SessionKey1 && (!ssh.rolesKnown || peer == 0))
    {
        ssh.legacyCipher = message.cipher;
        ssh.selected[2] = ssh.selected[3] = ssh1Cipher(message.cipher);
    }
    else if (message.type == SshMessage::Type::KexInit)
    {
        side.algorithms = message.algorithms;
        side.kexInit = true;
        side.firstKexPacketFollows = message.speculative;
    }
    else if (message.type == SshMessage::Type::NewKeys)
        side.newKeys = true;
    else if (message.type == SshMessage::Type::KeyReply && peer == 1)
    {
        // Keep a reply that arrived before the other peer's offers so the guessed exchange can be checked later.
        ssh.pendingReply.assign(message.reply.begin(), message.reply.end());
        ssh.pendingReplySpeculative = message.speculative;
    }
    if (!ssh.rolesKnown || !ssh.peers[0].kexInit || !ssh.peers[1].kexInit)
        return;

    // Infer initial selections from both preference lists; AEAD ciphers provide their own authentication.
    auto common = [](const std::string& client, const std::string& server)
    {
        std::istringstream offered(client);
        std::string name;
        const auto allowed = "," + server + ",";
        while (std::getline(offered, name, ','))
            if (name != "ext-info-c" && name != "ext-info-s" && !name.starts_with("kex-strict-") &&
                allowed.contains("," + name + ","))
                return name;
        return std::string{};
    };
    ssh.noCommon.clear();
    const char* categories[]{"key exchange", "host key", "client-to-server cipher", "server-to-client cipher",
        "client-to-server MAC", "server-to-client MAC", "client-to-server compression",
        "server-to-client compression"};
    for (size_t index = 0; index < ssh.selected.size(); ++index)
    {
        ssh.selected[index] = common(ssh.peers[0].algorithms[index], ssh.peers[1].algorithms[index]);
        if (index == 4 || index == 5)
        {
            const auto& cipher = ssh.selected[index - 2];
            if (cipher.ends_with("-gcm@openssh.com") || cipher == "chacha20-poly1305@openssh.com")
                ssh.selected[index] = "AEAD";
        }
        if (ssh.selected[index].empty())
            ssh.noCommon += (ssh.noCommon.empty() ? "" : ", ") + std::string(categories[index]);
    }
    if (!ssh.noCommon.empty())
        ssh.selected.fill({});
    if (!ssh.pendingReply.empty())
    {
        const auto first = [](const std::string& list) { return list.substr(0, list.find(',')); };
        const bool guessedCorrectly = !ssh.pendingReplySpeculative ||
            (first(ssh.peers[1].algorithms[0]) == ssh.selected[0] &&
                first(ssh.peers[1].algorithms[1]) == ssh.selected[1]);
        if (ssh.noCommon.empty() && ssh.hostKeySha256.empty() && guessedCorrectly)
            applyHostKey(ssh, ssh.pendingReply);
        std::vector<uint8_t>().swap(ssh.pendingReply);
    }
}

void PayloadSample::feed(Bytes bytes)
{
    bytes = bytes.first(std::min(bytes.size(), Maximum - bytes_));
    for (const auto byte : bytes)
    {
        if (bytes_ < prefix_.size())
            prefix_[bytes_] = byte;
        ++counts_[byte];
        ++bytes_;
    }
}

static constexpr double PossibleEncryptionEntropyThreshold = 7.8;

bool PayloadSample::classify(Observation& observation, int direction) const
{
    if (bytes_ < Minimum)
        return false;

    // Recognizable compressed containers are excluded; unidentified compression can still look encrypted.
    const auto* p = prefix_.data();
    if ((p[0] == 0x1f && p[1] == 0x8b) || (p[0] == 'P' && p[1] == 'K') ||
        (p[0] == 'B' && p[1] == 'Z' && p[2] == 'h') ||
        (p[0] == 0xfd && p[1] == '7' && p[2] == 'z' && p[3] == 'X' && p[4] == 'Z') ||
        (p[0] == 0x28 && p[1] == 0xb5 && p[2] == 0x2f && p[3] == 0xfd) ||
        ((p[0] & 15) == 8 && (p[0] >> 4) <= 7 && ((p[0] << 8) + p[1]) % 31 == 0))
        return false;
    double entropy = 0;
    for (const auto count : counts_)
        if (count)
        {
            const double probability = static_cast<double>(count) / bytes_;
            entropy -= probability * std::log2(probability);
        }
    if (entropy < PossibleEncryptionEntropyThreshold)
        return false;
    if (observation.raw.possibleEncryption && entropy <= observation.raw.entropy)
        return false;
    observation.protocol = Observation::Protocol::Unknown;
    observation.raw = {bytes_, entropy, direction, true};
    return true;
}

static CryptoSummary summarizeApplication(const Observation& observation)
{
    // Write the immutable application fields once and reuse their serialized values for the journal indexes.
    using Protocol = Observation::Protocol;
    const auto& fields = observation.application->fields;
    const auto protocol = observation.protocol;
    CryptoSummary summary;
    JsonObjectWriter data(fields.size() + 14, 512, true);
    const auto transport = protocol == Protocol::Eapol || protocol == Protocol::Macsec ? "Ethernet" :
        protocol == Protocol::Sctp ? "SCTP" : protocol == Protocol::Pptp && !observation.source.port ? "GRE" :
        protocol == Protocol::L2tp && !observation.udp ? "IP" : observation.udp ? "UDP" : "TCP";
    data.text("transport", transport);
    data.value("loopback", observation.loopback);
    data.value("ownership_until_us", observation.ownershipUntilUs);
    data.raw("selected_group_id", "null");
    data.text("group_class", "Not observed");
    data.raw("server_certificates", "[]");
    data.raw("client_certificates", "[]");
    for (const auto& [name, value] : fields.items())
        data.value(name, value);
    data.text("protocol", protocolName(protocol));
    data.text("evidence_source", "Packet");
    data.text("handshake_confirmation", "Protocol framing observed; authentication and completion unverified");

    // Name the observed protection layer without inferring whether authentication succeeded.
    if (protocol == Protocol::Dns || protocol == Protocol::Redis || protocol == Protocol::MongoDb ||
        protocol == Protocol::Mqtt || (protocol == Protocol::Amqp && fields.value("amqp_client_layer", "") == "AMQP"))
        summary.encryption = "Unencrypted";
    else if (protocol == Protocol::Macsec)
    {
        summary.encryption = fields.value("macsec_encrypted", false) ?
            "MACsec encryption indicated" : "MACsec integrity only";
        data.text("encryption", summary.encryption);
    }
    else if (protocol == Protocol::Sctp || protocol == Protocol::RdpUdp)
    {
        // Attribute an inner cipher only when a decoded server hello actually selected it.
        summary.encryption = fields.value(protocol == Protocol::Sctp ?
            "sctp_selected_cipher" : "rdp_udp_selected_cipher", "");
        if (!summary.encryption.empty())
            data.text("encryption", summary.encryption);
    }
    else if (protocol == Protocol::Snmp)
    {
        const bool privacy = fields.value("snmp_security_level", "") == "authPriv";
        summary.encryption = privacy ? "SNMP privacy indicated" : "Unencrypted";
        data.text("encryption", summary.encryption);
    }
    else if (protocol == Protocol::Http)
    {
        const bool envelope = fields.contains("winrm_encrypted_envelope");
        summary.encryption = envelope ? "WinRM message encryption indicated" : "Unencrypted";
        data.text("encryption", summary.encryption);
        data.text("handshake_confirmation", envelope ?
            "HTTP with a WinRM encrypted envelope, message protection unverified" :
            "HTTP observed; peer identity unverified");
    }
    else if (protocol == Protocol::Ipsec)
    {
        data.text("transport", observation.udp ? "UDP" : fields.value("ipsec_protocol", "IPsec"));
        if (fields.contains("ipsec_sa_source"))
            data.text("evidence_source", "Packet headers and Windows association metadata");
        if (fields.contains("ipsec_cipher"))
        {
            summary.encryption = fields.value("ipsec_cipher", "");
            summary.keyBits = fields.value("ipsec_key_bits", 0);
            data.text("encryption", summary.encryption);
            data.value("symmetric_key_bits", summary.keyBits);
            data.text("encryption_mode", fields.value("ipsec_cipher_mode", "Unknown"));
        }
    }
    else if (protocol == Protocol::Smb)
    {
        // Name an explicitly selected SMB cipher without treating negotiation as proof of encrypted traffic.
        const auto selected = fields.find("smb_selected_cipher");
        if (selected && selected->is_array() && selected->size() == 1 && (*selected)[0].is_string())
            for (const auto [id, name, bits] : {std::tuple{"0x0001", "AES-128-CCM", 128},
                {"0x0002", "AES-128-GCM", 128}, {"0x0003", "AES-256-CCM", 256}, {"0x0004", "AES-256-GCM", 256}})
                if ((*selected)[0] == id)
                {
                    summary.encryption = name;
                    summary.keyBits = bits;
                    data.text("encryption", name);
                    data.text("encryption_mode", std::string_view(name).ends_with("GCM") ? "GCM" : "CCM");
                    data.value("symmetric_key_bits", bits);
                    break;
                }
    }
    else if (protocol == Protocol::Rdp && fields.value("rdp_client_security_exchange_observed", false))
    {
        summary.exchange = "RSA";
        data.text("key_exchange", "RSA");
    }
    summary.json = data.dump();
    summary.indexed = indexEvidence(data);
    return summary;
}

CryptoSummary summarizeProtocol(const Observation& observation)
{
    if (observation.application && !observation.vpn)
        return summarizeApplication(observation);

    CryptoSummary summary;
    Json data{{"transport", observation.udp ? "UDP" : "TCP"},
        {"loopback", observation.loopback},
        {"ownership_until_us", observation.ownershipUntilUs},
        {"protocol", observation.protocol == Observation::Protocol::Ssh ? "SSH" : "Unknown"},
        {"evidence_source", observation.protocol == Observation::Protocol::Ssh ? "Packet" : "Statistical estimate"},
        {"handshake_confirmation", "Not confirmed by endpoint"}, {"selected_group_id", nullptr},
        {"group_class", "Not observed"}, {"server_certificates", Json::array()},
        {"client_certificates", Json::array()}};
    if (observation.protocol == Observation::Protocol::Ssh1)
    {
        const auto& ssh = *observation.ssh;
        data["protocol"] = "SSH 1.x";
        data["evidence_source"] = "Packet";
        data["ssh1_identification"] = Json::array();
        for (const auto& peer : ssh.peers)
            if (!peer.banner.empty())
                data["ssh1_identification"].push_back(peer.banner);
        if (ssh.serverKeyBits)
        {
            data["ssh1_server_rsa_bits"] = ssh.serverKeyBits;
            data["ssh1_host_rsa_bits"] = ssh.hostKeyBits;
            data["ssh1_authentication_mask"] = hex32(ssh.authenticationMask);
            data["ssh1_cipher_offers"] = Json::array();
            for (unsigned id = 0; id < 32; ++id)
                if (ssh.cipherMask & (1u << id))
                    data["ssh1_cipher_offers"].push_back(ssh1Cipher(id));
        }
        if (ssh.legacyCipher >= 0)
        {
            summary.exchange = "RSA";
            summary.encryption = ssh.selected[2];
            data["key_exchange"] = summary.exchange;
            data["encryption"] = summary.encryption;
            data["ssh1_selected_cipher"] = summary.encryption;
            if (ssh.serverKeyBits)
                data["ssh1_selection_offered"] = (ssh.cipherMask & (1u << ssh.legacyCipher)) != 0;
        }
    }
    else if (observation.vpn)
    {
        data.update(observation.vpn->fields);
        data["protocol"] = protocolName(observation.protocol);
        data["evidence_source"] = "Packet";
        data["vpn_authentication"] = "Unverified";
        data["handshake_confirmation"] = "Protocol messages observed; authentication and completion unverified";
        if (observation.protocol == Observation::Protocol::WireGuard)
        {
            summary.exchange = "Curve25519";
            summary.encryption = "ChaCha20-Poly1305";
            summary.keyBits = 256;
            summary.hash = "BLAKE2s";
            data["group_class"] = "Classical";
        }
        else if (observation.protocol == Observation::Protocol::Ike)
        {
            const auto selected = data.find("ike_selection");
            if (selected && selected->is_array() && selected->size() == 1)
                for (const auto& transform : (*selected)[0]["transforms"])
                {
                    const auto type = transform.value("type", 0);
                    if (type == 1)
                    {
                        summary.encryption = transform.value("name", "");
                        summary.keyBits = transform.value("key_bits", 0);
                    }
                    else if (type == 2)
                        summary.hash = transform.value("name", "");
                    else if (type == 4)
                        summary.exchange = transform.value("name", "");
                }
        }
        else if (observation.protocol == Observation::Protocol::IkeV1)
        {
            const auto selected = data.find("ikev1_selection");
            if (selected && selected->is_array() && selected->size() == 1)
            {
                const auto& transform = (*selected)[0];
                const int encryption = transform.value("encryption_id", 0);
                const int hash = transform.value("hash_id", 0);
                const int group = transform.value("group_id", 0);
                summary.encryption = encryption == 1 ? "DES_CBC" : encryption == 2 ? "IDEA_CBC" :
                    encryption == 5 ? "3DES_EDE" : encryption == 7 ? "AES_CBC" :
                    std::string("IKEv1 encryption ") + std::to_string(encryption);
                summary.keyBits = transform.value("key_bits", 0);
                if (!summary.keyBits)
                    summary.keyBits = encryption == 1 ? 56 : encryption == 2 ? 128 : encryption == 5 ? 168 : 0;
                summary.hash = hash == 1 ? "MD5" : hash == 2 ? "SHA-1" : hash == 4 ? "SHA-256" :
                    std::string("IKEv1 hash ") + std::to_string(hash);
                summary.exchange = group == 1 ? "MODP-768" : group == 2 ? "MODP-1024" :
                    group == 5 ? "MODP-1536" : group == 14 ? "MODP-2048" :
                    group == 19 ? "secp256r1" : group == 20 ? "secp384r1" :
                    std::string("IKEv1 group ") + std::to_string(group);
            }
        }
        else if (observation.clientHello || observation.serverHello)
        {
            auto inner = observation;
            inner.protocol = Observation::Protocol::Tls;
            inner.vpn.reset();
            CryptoCatalog catalog;
            const auto tls = catalog.summarize(inner, [](const std::string&, const std::string&, Bytes) {});
            data["openvpn_tls"] = Json::parse(tls.json);
            data["openvpn_tls"]["transport"] =
                observation.udp ? "OpenVPN control over UDP" : "OpenVPN control over TCP";
            data["openvpn_tls"]["offered_ciphers"] = observation.offeredCiphers;
            data["openvpn_tls"]["offered_versions"] = observation.offeredVersions;
            data["openvpn_tls"]["offered_alpn"] = observation.offeredAlpn;
            data["openvpn_tls"]["selected_cipher"] = observation.serverHello ?
                cipherName(observation.cipher) : "Not selected";
            data["openvpn_tls_sni"] = observation.sni;
            data["openvpn_tls_version"] = observation.serverHello ? versionName(observation.version) : "Not selected";
        }
        data["key_exchange"] = summary.exchange;
        data["encryption"] = summary.encryption;
        data["symmetric_key_bits"] = summary.keyBits ? Json(summary.keyBits) : Json(nullptr);
        data["protocol_hash"] = summary.hash;
    }
    else if (observation.protocol == Observation::Protocol::Unknown)
    {
        data["classification"] = "Possible encryption";
        data["sample_bytes"] = observation.raw.sampleBytes;
        data["sample_entropy"] = observation.raw.entropy;
        data["sample_direction"] = observation.raw.direction == 0 ? "Source to destination" : "Destination to source";
        data["classification_limit"] =
            "High entropy also occurs in compressed or random data; cipher and key size unknown";
        data["minimum_sample_bytes"] = PayloadSample::Minimum;
        data["maximum_sample_bytes"] = PayloadSample::Maximum;
        data["entropy_threshold"] = PossibleEncryptionEntropyThreshold;
    }
    else
    {
        const auto& ssh = *observation.ssh;
        data["ssh_roles_known"] = ssh.rolesKnown;
        data["ssh_host_key_type"] = ssh.hostKeyType;
        data["ssh_host_key_sha256"] = ssh.hostKeySha256;
        data["ssh_host_key_bits"] = ssh.hostKeyBits ? Json(ssh.hostKeyBits) : Json(nullptr);
        data["ssh_exchange_signature"] = ssh.exchangeSignature;
        data["ssh_host_key_trust"] = "Not verified";
        if (!ssh.hostCertificate.empty())
            data["ssh_host_certificate"] = Json::parse(ssh.hostCertificate);
        data["ssh_peers"] = Json::array();
        const char* names[] = {"key_exchange", "host_key", "cipher_c2s", "cipher_s2c", "mac_c2s", "mac_s2c",
            "compression_c2s", "compression_s2c", "languages_c2s", "languages_s2c"};
        for (const auto& peer : ssh.peers)
        {
            Json entry{{"banner", peer.banner}, {"kexinit_observed", peer.kexInit},
                {"newkeys_observed", peer.newKeys}, {"first_kex_packet_follows", peer.firstKexPacketFollows}};
            for (size_t index = 0; index < peer.algorithms.size(); ++index)
                entry[names[index]] = peer.algorithms[index];
            data["ssh_peers"].push_back(std::move(entry));
        }
        data["ssh_selection"] = Json::object();
        for (size_t index = 0; index < ssh.selected.size(); ++index)
            data["ssh_selection"][names[index]] = ssh.selected[index];
        data["ssh_no_common_algorithm"] = ssh.noCommon;
        data["ssh_selection_evidence"] = "Initial algorithm selection inferred from both KEXINIT lists and TCP roles";
        data["ssh_visibility"] =
            "Initial exchange only; authentication, application data, and later rekeying are encrypted";
        if (ssh.peers[0].newKeys && ssh.peers[1].newKeys)
            data["handshake_confirmation"] = "SSH NEWKEYS observed; authentication outcome unknown";
        summary.exchange = ssh.selected[0];
        summary.authentication = ssh.selected[1];
        data["key_exchange"] = summary.exchange;
        if (!summary.exchange.empty())
            data["group_class"] = summary.exchange.starts_with("mlkem768x25519-") ||
                summary.exchange.starts_with("sntrup761x25519-") ? "Hybrid post-quantum" :
                summary.exchange.starts_with("curve25519-") || summary.exchange.starts_with("ecdh-sha2-") ||
                summary.exchange.starts_with("diffie-hellman-") ? "Classical" : "Unknown";
        const auto& cipher = ssh.selected[2];
        for (const auto [prefix, algorithm, bits] : {std::tuple{"aes128-", "AES_128", 128},
            {"aes192-", "AES_192", 192}, {"aes256-", "AES_256", 256},
            {"chacha20-poly1305@openssh.com", "CHACHA20", 256}, {"3des-cbc", "3DES_EDE", 168},
            {"arcfour", "RC4_128", 128}})
            if (cipher.starts_with(prefix) && cipher == ssh.selected[3])
            {
                summary.encryption = algorithm;
                summary.keyBits = bits;
                break;
            }
        data["encryption"] = summary.encryption;
        data["encryption_mode"] = cipher != ssh.selected[3] ? "" : cipher.ends_with("-ctr") ? "CTR" :
            cipher.ends_with("-gcm@openssh.com") ? "GCM" : cipher.ends_with("-cbc") ? "CBC" :
            cipher == "chacha20-poly1305@openssh.com" ? "POLY1305" : "";
        data["symmetric_key_bits"] = summary.keyBits ? Json(summary.keyBits) : Json(nullptr);
        data["record_mac"] = ssh.selected[4] == ssh.selected[5] ? ssh.selected[4] : "";
    }
    summary.json = data.dump(true);
    summary.indexed = indexEvidence(data);
    return summary;
}

size_t Observation::Ssh::memory() const
{
    size_t bytes = noCommon.capacity() + hostKeyType.capacity() + hostKeySha256.capacity() +
        exchangeSignature.capacity() + hostCertificate.capacity() + pendingReply.capacity();
    for (const auto& peer : peers)
    {
        bytes += peer.banner.capacity();
        for (const auto& value : peer.algorithms)
            bytes += value.capacity();
    }
    for (const auto& value : selected)
        bytes += value.capacity();
    return bytes;
}
}

// luban.oferry.stun: the messages of STUN (RFC 8489) by which a node learns the address that others see it at, and asks whether another's
// answers (openferry 5.9, 5.10): the Binding request and the answer to it, with MESSAGE-INTEGRITY-SHA256 where the two share a secret.
export module luban.oferry.stun;

import std;
export import luban.oferry.udp;

export namespace luban::oferry::stun {

using Id = std::array<unsigned char, 12>;    // of a transaction: the answer has that of its request

struct Message {
    bool                    asks { false };    // a request; else an answer that succeeded
    Id                      id {};
    std::string             username;          // which secret the integrity is of; empty: none
    std::optional<Endpoint> seen;              // XOR-MAPPED-ADDRESS
};

// What the bytes are; nothing: no message of this kind.
std::optional<Message> read(std::string_view datagram);
// Whether the integrity is there and is of this password.
bool                   proves(std::string_view datagram, std::string_view password);

// A request: with a password, signed; without, padded so that no answer to it is longer (5.9).
std::string            request(const Id& id, std::string_view username = {}, std::string_view password = {});
// The answer to it, which says from where it came; signed where the request was.
std::string            success(const Id& id, const Endpoint& from, std::string_view password = {});
// What is answered to a datagram from there: without a password, by a node that others come to, to a request that proves nothing; with one, to a
// request that proves it. Nothing where it is no such request, or the answer would be longer than it. Nothing is kept.
std::optional<std::string> answer(std::string_view datagram, const Endpoint& from, std::string_view password = {});
// The `username` of a password: by which whoever is asked finds the password again.
std::string            name_of(std::string_view password);

}  // namespace luban::oferry::stun

module :private;

import mcpplibs.mwrap.libsodium;
import mcpplibs.os.net;

namespace luban::oferry::stun {

namespace {

namespace net = mcpplibs::os::net;

constexpr std::uint32_t kCookie = 0x2112A442;
constexpr std::uint16_t kBindingRequest = 0x0001, kBindingSuccess = 0x0101;
constexpr std::uint16_t kUsername = 0x0006, kIntegrity = 0x001C, kMapped = 0x0020, kSoftware = 0x8022;
constexpr std::size_t   kHead = 20, kMac = 32;
constexpr std::string_view kSoftwareName = "openferry, asking for its address";    // 33 bytes: a request with it is longer than an answer

std::uint16_t u16(std::string_view at) { return static_cast<std::uint16_t>(static_cast<unsigned char>(at[0]) << 8 | static_cast<unsigned char>(at[1])); }
void put16(std::string& to, std::size_t n) { to += {static_cast<char>(n >> 8), static_cast<char>(n & 255)}; }

void attribute(std::string& to, std::uint16_t type, std::string_view value) {
    put16(to, type);
    put16(to, value.size());
    to += value;
    to.append((4 - value.size() % 4) % 4, '\0');
}
std::string head(std::uint16_t type, const Id& id) {
    std::string out;
    put16(out, type);
    put16(out, 0);
    for (int i = 0; i < 4; ++i) out += static_cast<char>(kCookie >> (24 - 8 * i));
    for (const auto b : id) out += static_cast<char>(b);
    return out;
}
// The length in the head counts all after it.
void ends(std::string& message) {
    const auto length = message.size() - kHead;
    message[2] = static_cast<char>(length >> 8), message[3] = static_cast<char>(length & 255);
}

// The HMAC of the message up to `at`, with the length as if the integrity ended it (RFC 8489 14.6).
std::array<unsigned char, kMac> mac(std::string_view message, std::size_t at, std::string_view password) {
    std::string covered {message.substr(0, at)};
    const auto  length = at + 4 + kMac - kHead;
    covered[2] = static_cast<char>(length >> 8), covered[3] = static_cast<char>(length & 255);
    static_cast<void>(sodium_init());
    crypto_auth_hmacsha256_state state;
    crypto_auth_hmacsha256_init(&state, reinterpret_cast<const unsigned char*>(password.data()), password.size());
    crypto_auth_hmacsha256_update(&state, reinterpret_cast<const unsigned char*>(covered.data()), covered.size());
    std::array<unsigned char, kMac> out {};
    crypto_auth_hmacsha256_final(&state, out.data());
    return out;
}
void sign(std::string& message, std::string_view password) {
    const auto is = mac(message, message.size(), password);
    attribute(message, kIntegrity, {reinterpret_cast<const char*>(is.data()), is.size()});
}

// An address and a port are said XORed with the cookie and, for IPv6, the transaction (RFC 8489 14.2).
std::array<unsigned char, 16> mask(const Id& id) {
    std::array<unsigned char, 16> out {};
    for (int i = 0; i < 4; ++i) out[i] = static_cast<unsigned char>(kCookie >> (24 - 8 * i));
    std::ranges::copy(id, out.begin() + 4);
    return out;
}
std::string xored(const Endpoint& at, const Id& id) {
    const auto  bytes = at.address.bytes();
    const auto  with  = mask(id);
    std::string out {'\0', static_cast<char>(at.address.is_v4() ? 1 : 2)};
    put16(out, at.port ^ (kCookie >> 16));
    for (std::size_t i = 0; i < bytes.size(); ++i) out += static_cast<char>(bytes[i] ^ with[i]);
    return out;
}
std::optional<Endpoint> unxored(std::string_view value, const Id& id) {
    if (value.size() < 8 || (value[1] != 1 && value[1] != 2) || value.size() != (value[1] == 1 ? 8u : 20u)) return std::nullopt;
    const auto with = mask(id);
    const auto port = static_cast<std::uint16_t>(u16(value.substr(2)) ^ (kCookie >> 16));
    std::array<std::uint8_t, 16> bytes {};
    for (std::size_t i = 0; i < value.size() - 4; ++i) bytes[i] = static_cast<std::uint8_t>(static_cast<unsigned char>(value[4 + i]) ^ with[i]);
    if (value[1] == 1) return Endpoint{net::address::v4(bytes[0], bytes[1], bytes[2], bytes[3]), port};
    return Endpoint{net::address::v6(bytes), port};
}

// Each attribute as its type, where it begins, and its value; false: they do not fit the message.
bool walk(std::string_view datagram, const std::function<void(std::uint16_t, std::size_t, std::string_view)>& each) {
    for (std::size_t at = kHead; at < datagram.size();) {
        if (at + 4 > datagram.size()) return false;
        const auto type = u16(datagram.substr(at)), size = u16(datagram.substr(at + 2));
        if (at + 4 + size > datagram.size()) return false;
        each(type, at, datagram.substr(at + 4, size));
        at += 4 + (size + 3) / 4 * 4;
    }
    return true;
}

}  // namespace

std::optional<Message> read(std::string_view datagram) {
    if (datagram.size() < kHead || datagram.size() % 4 != 0 || u16(datagram.substr(2)) != datagram.size() - kHead) return std::nullopt;
    const auto type = u16(datagram);
    std::uint32_t cookie = 0;
    for (int i = 4; i < 8; ++i) cookie = cookie << 8 | static_cast<unsigned char>(datagram[i]);
    if ((type != kBindingRequest && type != kBindingSuccess) || cookie != kCookie) return std::nullopt;
    Message out {.asks = type == kBindingRequest, .id = {}, .username = {}, .seen = {}};
    std::ranges::copy(datagram.substr(8, 12), reinterpret_cast<char*>(out.id.data()));
    const auto fits = walk(datagram, [&](std::uint16_t kind, std::size_t, std::string_view value) {
        if (kind == kUsername) out.username = value;
        if (kind == kMapped) out.seen = unxored(value, out.id);
    });
    return fits ? std::optional{std::move(out)} : std::nullopt;
}

bool proves(std::string_view datagram, std::string_view password) {
    bool good = false;
    if (!read(datagram)) return false;
    walk(datagram, [&](std::uint16_t kind, std::size_t at, std::string_view value) {
        if (kind != kIntegrity || value.size() != kMac) return;
        const auto is = mac(datagram, at, password);
        good = sodium_memcmp(is.data(), value.data(), kMac) == 0;
    });
    return good;
}

std::string request(const Id& id, std::string_view username, std::string_view password) {
    auto out = head(kBindingRequest, id);
    if (password.empty()) attribute(out, kSoftware, kSoftwareName);
    else {
        attribute(out, kUsername, username);
        ends(out);
        sign(out, password);
    }
    ends(out);
    return out;
}

std::string success(const Id& id, const Endpoint& from, std::string_view password) {
    auto out = head(kBindingSuccess, id);
    attribute(out, kMapped, xored(from, id));
    ends(out);
    if (!password.empty()) sign(out, password);
    ends(out);
    return out;
}

std::optional<std::string> answer(std::string_view datagram, const Endpoint& from, std::string_view password) {
    const auto asked = read(datagram);
    if (!asked || !asked->asks) return std::nullopt;
    if (password.empty() ? !asked->username.empty() : asked->username != name_of(password) || !proves(datagram, password)) return std::nullopt;
    auto out = success(asked->id, from, password);
    if (out.size() > datagram.size()) return std::nullopt;
    return out;
}

std::string name_of(std::string_view password) {
    static_cast<void>(sodium_init());
    std::array<unsigned char, 32> digest {};
    crypto_hash_sha256(digest.data(), reinterpret_cast<const unsigned char*>(password.data()), password.size());
    std::string out;
    for (const auto b : std::span{digest}.first(16)) out += std::format("{:02x}", b);
    return out;
}

}  // namespace luban::oferry::stun

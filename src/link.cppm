// luban.oferry.link: one's own on a link (openferry 10): a datagram of 48 bytes that only those of the same domain can tell
// from any other. Where a system lets no program send to all, this alone is missing.
export module luban.oferry.link;

import std;
export import luban.oferry.stream;
export import openferry;

export namespace luban::oferry {

std::string                  says(const oself::Bytes32& secret, std::uint16_t port, std::span<const unsigned char, 8> chance);
std::optional<std::uint16_t> hears(const oself::Bytes32& secret, std::string_view datagram);

class Link {
public:
    using Secret = std::function<std::optional<oself::Bytes32>()>;    // of the domain; nothing: there is nobody to find
    using Heard  = std::function<void(std::string at)>;               // where one of the domain says that it listens
    // `listens`: the port this node takes connections at.
    Link(std::uint16_t listens, Secret secret, Heard heard, std::uint16_t port = openferry::link_port);
    ~Link();

    // To all of the link; at most once a minute. Whether it was sent.
    bool say();
    bool listening() const;    // another program of this computer may be at the port

    struct Impl;

private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace luban::oferry

module :private;

import mcpplibs.mwrap.libsodium;
import mcpplibs.os.net;
import openkal.types;
import openkal.datagram;
import openkal.timeout;
import openkal.stream;
import openkal.macros;

namespace luban::oferry {

namespace {

constexpr std::size_t kHead = 16;

std::array<unsigned char, 32> mark(const oself::Bytes32& secret, std::string_view head) {
    oself::ready();
    std::array<unsigned char, 32> out {};
    crypto_auth_hmacsha256(out.data(), reinterpret_cast<const unsigned char*>(head.data()), head.size(), secret.data());
    return out;
}

kal_endpoint endpoint(std::array<unsigned char, 4> address, std::uint16_t port) {
    kal_endpoint out {};
    std::ranges::copy(address, out.addr);
    out.addr_len = 4;
    out.port     = port;
    return out;
}

}  // namespace

std::string says(const oself::Bytes32& secret, std::uint16_t port, std::span<const unsigned char, 8> chance) {
    std::string out {openferry::link_word};
    out += static_cast<char>(port >> 8);
    out += static_cast<char>(port & 255);
    out.append(2, '\0');
    for (const auto b : chance) out += static_cast<char>(b);
    for (const auto b : mark(secret, out)) out += static_cast<char>(b);
    return out;
}

std::optional<std::uint16_t> hears(const oself::Bytes32& secret, std::string_view datagram) {
    if (datagram.size() != openferry::link_size || !datagram.starts_with(openferry::link_word)) return std::nullopt;
    const auto is = mark(secret, datagram.substr(0, kHead));
    if (sodium_memcmp(is.data(), datagram.data() + kHead, is.size()) != 0) return std::nullopt;
    const auto port = static_cast<std::uint16_t>(static_cast<unsigned char>(datagram[4]) << 8 | static_cast<unsigned char>(datagram[5]));
    return port == 0 ? std::nullopt : std::optional{port};
}

struct Link::Impl {
    std::uint16_t                                        listens, port;
    Secret                                               secret;
    Heard                                                heard;
    kal_datagram                                         in {}, out {};
    std::mutex                                           lock;
    std::set<std::string, std::less<>>                   own;     // what this one said comes to itself as well
    std::optional<std::chrono::steady_clock::time_point> said;
    std::jthread                                         waits;

    ~Impl() {
        waits.request_stop();
        if (waits.joinable()) waits.join();
        for (auto& d : {in, out})
            if (d.h) kal_close({kal::macros::KAL_KIND_DATAGRAM_M, d.h});
    }
    void listen(std::stop_token enough) {
        std::array<char, 512> piece {};
        while (!enough.stop_requested()) {
            kal_endpoint from {};
            const auto   n = kal_timeout_recv_from(in, piece.data(), piece.size(), &from, 200'000'000u);
            if (n <= 0) {
                if (n != -kal_err_again) std::this_thread::sleep_for(milliseconds{50});
                continue;
            }
            const std::string_view came{piece.data(), static_cast<std::size_t>(n)};
            const auto             of = secret();
            const auto             at = of ? hears(*of, came) : std::nullopt;
            if (!at || from.addr_len != 4) continue;
            {
                const std::scoped_lock held{lock};
                if (own.contains(came)) continue;
            }
            heard(std::format("{}.{}.{}.{}:{}", from.addr[0], from.addr[1], from.addr[2], from.addr[3], *at));
        }
    }
};

Link::Link(std::uint16_t listens, Secret secret, Heard heard, std::uint16_t port) : impl_(std::make_unique<Impl>()) {
    impl_->listens = listens;
    impl_->port    = port;
    impl_->secret  = std::move(secret);
    impl_->heard   = std::move(heard);
    const auto all = endpoint({0, 0, 0, 0}, port), any = endpoint({0, 0, 0, 0}, 0);
    if (kal_datagram_open(&any, &impl_->out) != kal_ok) impl_->out = {};
    if (kal_datagram_open(&all, &impl_->in) != kal_ok) impl_->in = {};
    else impl_->waits = std::jthread{[of = impl_.get()](std::stop_token enough) { of->listen(enough); }};
}
Link::~Link() = default;

bool Link::listening() const { return impl_->in.h != 0; }

bool Link::say() {
    auto&      of  = *impl_;
    const auto now = std::chrono::steady_clock::now();
    const auto secret = of.secret();
    if (!secret || of.out.h == 0) return false;
    std::string text;
    {
        const std::scoped_lock held{of.lock};
        if (of.said && now - *of.said < openferry::link_rest) return false;
        std::array<unsigned char, 8> chance {};
        oself::ready();
        randombytes_buf(chance.data(), chance.size());
        text = says(*secret, of.listens, chance);
        if (of.own.size() > 64) of.own.clear();
        of.own.insert(text);
        of.said = now;
    }
    const auto all = endpoint({255, 255, 255, 255}, of.port);
    return kal_datagram_send_to(of.out, text.data(), text.size(), &all) == static_cast<kal_intptr>(text.size());
}

}  // namespace luban::oferry

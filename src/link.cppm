// luban.oferry.link: one's own on a link (openferry 10): a datagram of 48 bytes that only those of the same domain can tell
// from any other. Where a system lets no program send to all, this alone is missing.
export module luban.oferry.link;

import std;
export import luban.oferry.stream;
export import openferry;

export namespace luban::oferry {

std::string                        says(const oself::Bytes32& secret, openferry::LinkSaid what, std::span<const unsigned char, 8> chance);
std::optional<openferry::LinkSaid> hears(const oself::Bytes32& secret, std::string_view datagram);
// Of one that pairs (openferry 10.6): of nobody that could be told. The second: the port it listens at.
std::string                        says_it_pairs(std::uint16_t port, std::span<const unsigned char, 40> chance);
std::optional<std::uint16_t>       hears_it_pairs(std::string_view datagram);

class Link {
public:
    // Whom there is to find. Nothing of all of it: nobody.
    struct Finds {
        std::optional<oself::Bytes32> secret;             // of the domain
        bool                          joins { false };    // whose this node is was said to it, and the secret did not come yet
        bool                          lacks { false };    // a node of the domain was not found yet
    };
    using Whom  = std::function<Finds()>;
    // Where one of the domain says that it listens; or somebody who may be, where this one joins; or, `pairs`, somebody whose person is at it.
    using Heard = std::function<void(std::string at, bool pairs)>;
    // `listens`: the port this node takes connections at; 0: at none.
    Link(std::uint16_t listens, Whom whom, Heard heard, std::uint16_t port = openferry::link_port);
    ~Link();

    // To all of the link: at most once a minute, or, where it `asks` whoever hears it to say the same, once a second: one that asks too
    // soon does as soon as it may. Whether it was sent now.
    bool say(bool asks = false);
    bool listening() const;    // another program of this computer may be at the port
    // Until it is said otherwise this node says every two seconds that it pairs, and hears others that do.
    void pairs(bool does);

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

constexpr std::size_t kHead  = 16;
constexpr auto        kMeets = std::chrono::seconds{10};    // one that pairs is tried again after so long, where it did not come to anything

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

std::string says(const oself::Bytes32& secret, openferry::LinkSaid what, std::span<const unsigned char, 8> chance) {
    std::string out {openferry::link_word};
    out += static_cast<char>(what.port >> 8);
    out += static_cast<char>(what.port & 255);
    out += static_cast<char>(what.asks);
    out += '\0';
    for (const auto b : chance) out += static_cast<char>(b);
    for (const auto b : mark(secret, out)) out += static_cast<char>(b);
    return out;
}

namespace {

// What it says, whoever says it.
std::optional<openferry::LinkSaid> reads(std::string_view datagram) {
    if (datagram.size() != openferry::link_size || !datagram.starts_with(openferry::link_word) || static_cast<unsigned char>(datagram[6]) > 1 || static_cast<unsigned char>(datagram[7]) > 1) return std::nullopt;
    return openferry::LinkSaid{.port = static_cast<std::uint16_t>(static_cast<unsigned char>(datagram[4]) << 8 | static_cast<unsigned char>(datagram[5])), .asks = datagram[6] == 1, .pairs = datagram[7] == 1};
}

}  // namespace

std::optional<openferry::LinkSaid> hears(const oself::Bytes32& secret, std::string_view datagram) {
    const auto said = reads(datagram);
    if (!said) return std::nullopt;
    const auto is = mark(secret, datagram.substr(0, kHead));
    return sodium_memcmp(is.data(), datagram.data() + kHead, is.size()) == 0 ? said : std::nullopt;
}

std::string says_it_pairs(std::uint16_t port, std::span<const unsigned char, 40> chance) {
    std::string out {openferry::link_word};
    out += {static_cast<char>(port >> 8), static_cast<char>(port & 255), '\1', '\1'};
    for (const auto b : chance) out += static_cast<char>(b);
    return out;
}
std::optional<std::uint16_t> hears_it_pairs(std::string_view datagram) {
    const auto said = reads(datagram);
    return said && said->pairs && said->asks ? std::optional{said->port} : std::nullopt;
}

struct Link::Impl {
    using Clock = std::chrono::steady_clock;
    std::uint16_t                      listens, port;
    Whom                               whom;
    Heard                              heard;
    kal_datagram                       in {}, out {};
    std::mutex                         lock;
    std::set<std::string, std::less<>> own;     // what this one said comes to itself as well
    std::optional<Clock::time_point>   said;
    std::map<std::string, Clock::time_point, std::less<>> tried, met;    // of the last minute, by whoever could not be told; and of those that pair
    std::atomic<bool>                  pairs { false };
    std::atomic<bool>                  owes { false }, wants { false };    // an answer to somebody who asked; and to ask itself, both as soon as it may
    std::jthread                       waits, tells;    // the second: that it pairs, also where another program is at the port and this one hears nothing

    ~Impl() {
        tells = {};
        waits.request_stop();
        if (waits.joinable()) waits.join();
        for (auto& d : {in, out})
            if (d.h) kal_close({kal::macros::KAL_KIND_DATAGRAM_M, d.h});
    }
    bool say(bool asks, milliseconds rest) {
        const auto finds = whom();
        if ((!finds.secret && !finds.joins) || out.h == 0) return false;
        std::string text;
        {
            const std::scoped_lock held{lock};
            const auto             now = Clock::now();
            if (said && now - *said < rest) return false;
            std::array<unsigned char, 8> chance {};
            oself::Bytes32               none {};    // of nobody: whoever hears it cannot tell it
            oself::ready();
            randombytes_buf(chance.data(), chance.size());
            randombytes_buf(none.data(), none.size());
            text = says(finds.secret.value_or(none), {.port = listens, .asks = asks || !finds.secret}, chance);
            if (own.size() > 64) own.clear();
            own.insert(text);
            said = now;
        }
        return sends(text);
    }
    bool sends(const std::string& text) {
        const auto all = endpoint({255, 255, 255, 255}, port);
        return kal_datagram_send_to(out, text.data(), text.size(), &all) == static_cast<kal_intptr>(text.size());
    }
    void says_so() {
        std::array<unsigned char, 40> chance {};
        oself::ready();
        randombytes_buf(chance.data(), chance.size());
        const auto text = says_it_pairs(listens, chance);
        {
            const std::scoped_lock held{lock};
            if (own.size() > 64) own.clear();
            own.insert(text);
        }
        static_cast<void>(sends(text));
    }
    // Whether this one, whom nobody can tell, is tried: a stranger on the link leads this node to no more than that.
    bool tries(const std::string& at, std::map<std::string, Clock::time_point, std::less<>>& tried, milliseconds rest) {
        const std::scoped_lock held{lock};
        const auto             now = Clock::now();
        std::erase_if(tried, [&](const auto& one) { return now - one.second > rest; });
        return tried.size() < openferry::link_tries && tried.emplace(at, now).second;
    }
    void hear(std::string_view came, const kal_endpoint& from) {
        const auto said = reads(came);
        if (!said || from.addr_len != 4) return;
        {
            const std::scoped_lock held{lock};
            if (own.contains(came)) return;
        }
        const auto at    = std::format("{}.{}.{}.{}:{}", from.addr[0], from.addr[1], from.addr[2], from.addr[3], said->port);
        if (said->pairs) {
            if (pairs && said->port != 0 && tries(at, met, kMeets)) heard(at, true);
            return;
        }
        const auto finds = whom();
        const bool ours  = finds.secret && hears(*finds.secret, came);
        if (said->port != 0 && (ours || (!finds.secret && finds.joins && tries(at, tried, openferry::link_rest)))) heard(at, false);
        if (said->asks && (ours || (finds.secret && finds.lacks))) owes = true;
    }
    void listen(std::stop_token enough) {
        std::array<char, 512> piece {};
        while (!enough.stop_requested()) {
            kal_endpoint from {};
            const auto   n = kal_timeout_recv_from(in, piece.data(), piece.size(), &from, 200'000'000u);
            if (n > 0) hear({piece.data(), static_cast<std::size_t>(n)}, from);
            else if (n != -kal_err_again) std::this_thread::sleep_for(milliseconds{50});
            // What asks answers as well.
            if (wants && say(true, openferry::link_again)) wants = owes = false;
            else if (owes && say(false, openferry::link_again)) owes = false;
        }
    }
};

Link::Link(std::uint16_t listens, Whom whom, Heard heard, std::uint16_t port) : impl_(std::make_unique<Impl>()) {
    impl_->listens = listens;
    impl_->port    = port;
    impl_->whom    = std::move(whom);
    impl_->heard   = std::move(heard);
    const auto all = endpoint({0, 0, 0, 0}, port), any = endpoint({0, 0, 0, 0}, 0);
    if (kal_datagram_open(&any, &impl_->out) != kal_ok) impl_->out = {};
    if (kal_datagram_open(&all, &impl_->in) != kal_ok) impl_->in = {};
    else impl_->waits = std::jthread{[of = impl_.get()](std::stop_token enough) { of->listen(enough); }};
}
Link::~Link() = default;

bool Link::listening() const { return impl_->in.h != 0; }
void Link::pairs(bool does) {
    auto& of = *impl_;
    of.tells = {};    // whoever told so before is done first
    of.pairs = does;
    if (!does || of.out.h == 0) return;
    // For as long as a node pairs, also where nobody comes to end it.
    of.tells = std::jthread{[&of](std::stop_token enough) {
        std::mutex                  lock;
        std::condition_variable_any never;
        const auto                  until = Impl::Clock::now() + openferry::pairs_for;
        for (std::unique_lock held{lock}; !enough.stop_requested() && Impl::Clock::now() < until; never.wait_for(held, enough, openferry::pairs_again, [] { return false; })) of.says_so();
        if (!enough.stop_requested()) of.pairs = false;
    }};
}
bool Link::say(bool asks) {
    const bool sent = impl_->say(asks, asks ? openferry::link_again : openferry::link_rest);
    if (asks) impl_->wants = !sent;
    return sent;
}

}  // namespace luban::oferry

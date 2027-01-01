// luban.oferry.udp: datagrams to and from others, at one port: what a system has of them (openkal.datagram), and what a case has in place of it,
// a network that loses, delays and translates as those between two homes do.
export module luban.oferry.udp;

import std;
import mcpplibs.os.net;

export namespace luban::oferry {

using Endpoint = mcpplibs::os::net::endpoint;

class Udp {
public:
    virtual ~Udp() = default;
    virtual Endpoint                   here() const = 0;    // the address may be that of no one interface
    // Never waits for the other side, and nothing tells whether it came.
    virtual void                       send(const Endpoint& to, std::span<const std::byte> datagram) = 0;
    // The next, and whom it is from; nothing where none came within `most`, or `wake` was called. One thread receives.
    virtual std::optional<std::size_t> receive(std::span<std::byte> into, Endpoint& from, std::chrono::nanoseconds most) = 0;
    virtual void                       wake() = 0;
};

// At an address and port of this system. An address that is none of its own (`0.0.0.0`, `::`): by every address it has, IPv4 and, where there is
// one, IPv6; port 0: one that is free.
std::expected<std::unique_ptr<Udp>, std::string> udp(const Endpoint& at = {});

}  // namespace luban::oferry

module :private;

import openkal.datagram;
import openkal.macros;
import openkal.stream;
import openkal.timeout;
import openkal.types;

namespace luban::oferry {

namespace {

namespace net = mcpplibs::os::net;

kal_endpoint kal_of(const Endpoint& one) {
    kal_endpoint out {};
    const auto   bytes = one.address.bytes();
    std::ranges::copy(bytes, out.addr);
    out.addr_len = static_cast<decltype(out.addr_len)>(bytes.size());
    out.port     = one.port;
    return out;
}
// An IPv4 address is one, also where a socket of both says it as IPv6 has it.
Endpoint read(const kal_endpoint& one) {
    const std::span bytes {reinterpret_cast<const unsigned char*>(one.addr), 16};
    const auto      port = static_cast<std::uint16_t>(one.port);
    constexpr std::array<unsigned char, 12> kMapped {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (one.addr_len == 4) return {net::address::v4(bytes[0], bytes[1], bytes[2], bytes[3]), port};
    if (std::ranges::equal(bytes.first(12), kMapped)) return {net::address::v4(bytes[12], bytes[13], bytes[14], bytes[15]), port};
    std::array<std::uint8_t, 16> all {};
    std::ranges::copy(bytes, all.begin());
    return {net::address::v6(all), port};
}

// One socket of IPv4 and one of IPv6, or the one there is. On some systems the one of IPv6 takes both, and none of IPv4 can be had beside it.
class Socket final : public Udp {
public:
    Socket(kal_datagram four, kal_datagram six, Endpoint here) : four_{four}, six_{six}, here_{here} {
        if (four_.h && six_.h) hears_ = std::jthread{[this](std::stop_token over) { hears(over); }};
    }
    ~Socket() override {
        hears_ = {};
        for (const auto one : {four_, six_})
            if (one.h) kal_close({kal::macros::KAL_KIND_DATAGRAM_M, one.h});
    }
    Endpoint here() const override { return here_; }
    void send(const Endpoint& to, std::span<const std::byte> datagram) override {
        auto       at = kal_of(to);
        const bool by_four = to.address.is_v4() && four_.h;
        if (!by_four && to.address.is_v4()) at = mapped(to);
        if (const auto by = by_four ? four_ : six_; by.h) static_cast<void>(kal_datagram_send_to(by, datagram.data(), datagram.size(), &at));
    }
    std::optional<std::size_t> receive(std::span<std::byte> into, Endpoint& from, std::chrono::nanoseconds most) override {
        // What came by the other socket, and that somebody wakes this one, comes as a datagram to itself: one wait for all.
        kal_endpoint by {};
        const auto   n = kal_timeout_recv_from(waited(), into.data(), into.size(), &by, static_cast<kal_u64>(std::max<std::int64_t>(most.count(), 1)));
        if (n < 0) {
            if (n != -kal_err_again) std::this_thread::sleep_for(std::chrono::milliseconds{5});    // an address that was sent to refuses, or the network is gone for a while
            return std::nullopt;
        }
        from = read(by);
        if (n != 0 || !from.address.is_loopback() || from.port != here_.port) return static_cast<std::size_t>(n);
        const std::scoped_lock held{lock_};
        if (came_.empty()) return std::nullopt;
        auto [bytes, whom] = std::move(came_.front());
        came_.pop_front();
        from = whom;
        const auto size = std::min(bytes.size(), into.size());
        std::ranges::copy_n(bytes.begin(), static_cast<std::ptrdiff_t>(size), into.begin());
        return size;
    }
    void wake() override {
        const Endpoint itself {net::address::loopback_v4(), here_.port};
        const auto     at = four_.h ? kal_of(itself) : mapped(itself);
        static_cast<void>(kal_datagram_send_to(waited(), "", 0, &at));
    }

private:
    kal_datagram waited() const { return four_.h ? four_ : six_; }
    // An IPv4 address as a socket of IPv6 takes it.
    static kal_endpoint mapped(const Endpoint& one) {
        std::array<std::uint8_t, 16> all {};
        all[10] = all[11] = 0xff;
        std::ranges::copy(one.address.bytes(), all.begin() + 12);
        return kal_of({net::address::v6(all), one.port});
    }
    void hears(std::stop_token over) {
        std::vector<std::byte> into(2048);
        while (!over.stop_requested()) {
            kal_endpoint by {};
            const auto   n = kal_timeout_recv_from(six_, into.data(), into.size(), &by, 200'000'000u);
            if (n <= 0) {
                if (n < 0 && n != -kal_err_again) std::this_thread::sleep_for(std::chrono::milliseconds{50});
                continue;
            }
            {
                const std::scoped_lock held{lock_};
                if (came_.size() >= 4096) continue;
                came_.emplace_back(std::vector<std::byte>(into.begin(), into.begin() + n), read(by));
            }
            wake();
        }
    }

    kal_datagram four_ {}, six_ {};
    Endpoint     here_;
    std::mutex   lock_;
    std::deque<std::pair<std::vector<std::byte>, Endpoint>> came_;    // by IPv6
    std::jthread hears_;
};

// Opened at that address, and at which port it is then.
std::optional<std::pair<kal_datagram, std::uint16_t>> opened(const Endpoint& at) {
    const auto   where = kal_of(at);
    kal_datagram one {};
    if (kal_datagram_open(&where, &one) != kal_ok) return std::nullopt;
    kal_endpoint local {};
    if (kal_datagram_local(one, &local) != kal_ok) {
        kal_close({kal::macros::KAL_KIND_DATAGRAM_M, one.h});
        return std::nullopt;
    }
    return std::pair{one, static_cast<std::uint16_t>(local.port)};
}

}  // namespace

std::expected<std::unique_ptr<Udp>, std::string> udp(const Endpoint& at) {
    const bool every = at.address.is_unspecified();
    // IPv6 first: where its socket takes IPv4 as well, the port is not to be had a second time.
    const auto six  = every || at.address.is_v6() ? opened({every ? net::address::any_v6() : at.address, at.port}) : std::nullopt;
    const auto four = every || at.address.is_v4() ? opened({every ? net::address::any_v4() : at.address, six ? six->second : at.port}) : std::nullopt;
    if (!six && !four) return std::unexpected(std::format("nothing comes in at {}", at.to_string()));
    const Endpoint here {at.address, four ? four->second : six->second};
    return std::make_unique<Socket>(four ? four->first : kal_datagram{}, six ? six->first : kal_datagram{}, here);
}

}  // namespace luban::oferry

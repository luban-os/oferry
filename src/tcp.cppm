// luban.oferry.tcp: how a stream to somebody is made, one maker for each `by` of a card (openferry 3), and the first of them:
// TCP at an address. Another way of reaching somebody is another maker, and nothing above it changes.
export module luban.oferry.tcp;

import std;
export import luban.oferry.stream;
export import luban.oferry.udp;

export namespace luban::oferry {

class Maker {
public:
    virtual ~Maker() = default;
    virtual std::string_view                by() const = 0;
    // Within `most`, and not after `enough`; else why not, in a line.
    virtual std::expected<Way, std::string> reach(std::string_view to, milliseconds most, std::stop_token enough = {}) = 0;
    // Where datagrams reach whoever listens at `to` (openferry 5.8); nowhere, where this way has none.
    virtual std::vector<Endpoint>           datagrams(std::string_view) { return {}; }
};

// The addresses of a name of the DNS; without it a node is reached by its address alone.
using Resolve = std::function<std::vector<std::string>(std::string_view host)>;
std::unique_ptr<Maker> tcp(Resolve resolve = {});

// `<host>:<port>` as a card has it (openferry 3); nothing where it is none.
struct Place {
    std::string   host;    // an IPv6 address without its brackets
    std::uint16_t port { 0 };
};
std::optional<Place> place_in(std::string_view text);
// Whether anybody can come to it: no address that only a computer, a link or a private network has. Of a name nobody knows.
bool is_for_all(std::string_view place);

// Where others come in: `0.0.0.0:7411`, `[::]:0`. Whoever comes is given to `comes`, which does not keep the door waiting.
class Door {
public:
    static std::expected<std::unique_ptr<Door>, std::string> open(std::string_view at, std::function<void(Way)> comes);
    ~Door();
    std::uint16_t port() const;

    struct Impl;
    explicit Door(std::unique_ptr<Impl> impl);

private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace luban::oferry

module :private;

import mcpplibs.os.net;

namespace luban::oferry {

namespace {

namespace net = mcpplibs::os::net;
namespace ipc = mcpplibs::os::ipc;

class Connection final : public Stream {
public:
    explicit Connection(ipc::connection of) : of_(std::move(of)) {}
    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override {
        const auto came = of_.read_for(most, into.size());
        if (!came) return 0;
        if (!*came) return std::nullopt;
        std::ranges::copy(**came, into.begin());
        return (*came)->size();
    }
    bool write(std::string_view bytes) override { return of_.write(bytes).has_value(); }
    void end() override { of_.shutdown(); }
    std::string here() const override {
        const auto at = net::local(of_);
        return at ? at->address.to_string() : std::string{};
    }

private:
    ipc::connection of_;
};

// openkal's connect waits as long as the system does. It is made on a thread of its own, and nobody waits longer than they said.
struct Tried {
    std::mutex                     lock;
    std::condition_variable_any    done;
    std::optional<ipc::connection> made;
    std::string                    why { "it did not answer in time" };
    bool                           over { false };
};

class Tcp final : public Maker {
public:
    explicit Tcp(Resolve resolve) : resolve_(std::move(resolve)) {}
    std::string_view by() const override { return "tcp"; }
    std::vector<Endpoint> datagrams(std::string_view to) override {
        const auto place = place_in(to);
        std::vector<Endpoint> out;
        if (place)
            for (const auto& address : addresses(place->host)) out.push_back({address, place->port});
        return out;
    }
    std::expected<Way, std::string> reach(std::string_view to, milliseconds most, std::stop_token enough) override {
        const auto place = place_in(to);
        if (!place) return std::unexpected("it is no address");
        const auto  all = addresses(place->host);
        std::string why = "its name has no address";
        for (const auto until = std::chrono::steady_clock::now() + most; const auto& address : all) {
            auto tried = std::make_shared<Tried>();
            std::thread{[tried, at = net::endpoint{address, place->port}] {
                auto made = net::connect(at);
                const std::scoped_lock held{tried->lock};
                if (made) tried->made = std::move(*made);
                else tried->why = made.error().message();
                tried->over = true;
                tried->done.notify_all();
            }}.detach();
            std::unique_lock held{tried->lock};
            tried->done.wait_until(held, enough, until, [&] { return tried->over; });
            if (tried->made) return std::make_unique<Connection>(std::move(*std::exchange(tried->made, std::nullopt)));
            why = tried->why;
            if (enough.stop_requested()) break;
        }
        return std::unexpected(std::move(why));
    }

private:
    std::vector<net::address> addresses(const std::string& host) const {
        std::vector<net::address> out;
        if (const auto is = net::address::parse(host)) out.push_back(*is);
        else if (resolve_)
            for (const auto& one : resolve_(host))
                if (const auto found = net::address::parse(one)) out.push_back(*found);
        return out;
    }

    Resolve resolve_;
};

}  // namespace

std::unique_ptr<Maker> tcp(Resolve resolve) { return std::make_unique<Tcp>(std::move(resolve)); }

std::optional<Place> place_in(std::string_view text) {
    const auto colon = text.rfind(':');
    if (colon == text.npos) return std::nullopt;
    auto       host = text.substr(0, colon);
    const auto port = text.substr(colon + 1);
    unsigned   n    = 0;
    if (const auto [end, bad] = std::from_chars(port.data(), port.data() + port.size(), n); bad != std::errc{} || end != port.data() + port.size() || n == 0 || n > 65535) return std::nullopt;
    if (host.starts_with('[') && host.ends_with(']')) {
        host = host.substr(1, host.size() - 2);
        if (!host.contains(':') || host.find_first_not_of("0123456789abcdefABCDEF:.%") != host.npos) return std::nullopt;
    } else if (host.empty() || host.starts_with('.') || host.starts_with('-')
               || host.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-") != host.npos) {
        return std::nullopt;
    }
    return Place{std::string{host}, static_cast<std::uint16_t>(n)};
}

bool is_for_all(std::string_view text) {
    const auto place = place_in(text);
    if (!place) return false;
    unsigned a = 0, b = 0;
    if (place->host.contains(':')) {
        const auto host = place->host | std::views::transform([](char c) { return c >= 'A' && c <= 'F' ? static_cast<char>(c + 32) : c; }) | std::ranges::to<std::string>();
        // fc00::/7, fe80::/10, and the two that no other computer has.
        return !(host == "::1" || host == "::" || host.starts_with("fc") || host.starts_with("fd") || host.starts_with("fe8") || host.starts_with("fe9") || host.starts_with("fea") || host.starts_with("feb"));
    }
    if (place->host.find_first_not_of("0123456789.") != place->host.npos) return place->host != "localhost" && !place->host.ends_with(".local") && !place->host.ends_with(".localhost");
    const auto* end = place->host.data() + place->host.size();
    if (const auto one = std::from_chars(place->host.data(), end, a); one.ec == std::errc{} && one.ptr != end) std::from_chars(one.ptr + 1, end, b);
    return !(a == 0 || a == 10 || a == 127 || (a == 100 && b >= 64 && b < 128) || (a == 169 && b == 254) || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168));
}

struct Door::Impl {
    ipc::listener             listens;
    std::uint16_t             port { 0 };
    std::function<void(Way)>  comes;
    std::jthread              waits;
};

Door::Door(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Door::~Door() = default;
std::uint16_t Door::port() const { return impl_->port; }

std::expected<std::unique_ptr<Door>, std::string> Door::open(std::string_view at, std::function<void(Way)> comes) {
    const auto where = net::endpoint::parse(at);
    if (!where) return std::unexpected(std::format("`{}` is no address and port", at));
    auto listens = net::listen(*where);
    if (!listens) return std::unexpected(listens.error().message());
    const auto here = net::local(*listens);
    auto impl = std::make_unique<Impl>();
    impl->port    = here ? here->port : where->port;
    impl->comes   = std::move(comes);
    impl->listens = std::move(*listens);
    impl->waits   = std::jthread{[of = impl.get()](std::stop_token enough) {
        while (!enough.stop_requested()) {
            auto one = of->listens.accept_for(std::chrono::milliseconds{200});
            if (one && *one) of->comes(std::make_unique<Connection>(std::move(**one)));
            else if (!one) std::this_thread::sleep_for(std::chrono::milliseconds{50});    // for want of room, or it had gone already
        }
    }};
    return std::make_unique<Door>(std::move(impl));
}

}  // namespace luban::oferry

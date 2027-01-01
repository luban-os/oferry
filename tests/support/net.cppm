// luban.oferry.testing.net: a network for the tests, which loses, delays and holds back as is said, with routers that translate and refuse as those
// of homes do (RFC 4787). What it does to a run is the same each time but for the threads. It knows nothing of oferry: a test wraps a place.
export module luban.oferry.testing.net;

import std;
export import mcpplibs.os.net;

export namespace luban::oferry::testing {

using Endpoint = mcpplibs::os::net::endpoint;
using Address  = mcpplibs::os::net::address;

struct Weather {
    std::chrono::microseconds delay { 0 };
    double                    loss { 0 };    // of each datagram, in each direction
    double                    rate { 0 };    // bytes a second from one place; 0: as they come
};

// By which port a datagram leaves: one for all it sends to, or another for each (a "symmetric" one). And what it lets in: anything; what comes
// from an address something was sent to; or only from the address and port.
enum class Mapping : std::uint8_t { same, each };
enum class Filter : std::uint8_t { any, address, port };

// What a home has between itself and the others. With an address of its own outside it translates; without one it only refuses, as a firewall
// does for IPv6.
class Router {
public:
    Router(std::optional<Address> outside, Mapping mapping, Filter filter) : outside_(outside), mapping_(mapping), filter_(filter) {}
    // It forgets what it had: what is behind it is seen at other ports from now on, and is refused what it had let in.
    void rebinds() {
        const std::scoped_lock held{lock_};
        ports_.clear();
        open_.clear();
    }

private:
    friend class Net;
    std::optional<Address>                               outside_;
    Mapping                                              mapping_;
    Filter                                               filter_;
    std::mutex                                           lock_;
    std::map<std::pair<Endpoint, Endpoint>, std::uint16_t> ports_;    // by whom inside, and to whom where each has another
    std::map<std::uint16_t, std::set<Endpoint>>          open_;     // to whom something went, by the port outside
    std::map<std::uint16_t, Endpoint>                    inside_;
    std::uint16_t                                        next_ { 40000 };

    // As what `from` is seen when it sends to `to`, which is let in from now on.
    Endpoint out(const Endpoint& from, const Endpoint& to) {
        const std::scoped_lock held{lock_};
        auto seen = from;
        if (outside_) {
            auto& port = ports_[{from, mapping_ == Mapping::each ? to : Endpoint{}}];
            if (port == 0) port = next_++;
            seen = {*outside_, port};
        }
        open_[seen.port].insert(to);
        inside_.insert_or_assign(seen.port, from);
        return seen;
    }
    // Whom a datagram from `from` to `to` outside is for; nothing: it is refused.
    std::optional<Endpoint> in(const Endpoint& to, const Endpoint& from) {
        const std::scoped_lock held{lock_};
        const auto open = open_.find(to.port);
        if (open == open_.end()) return filter_ == Filter::any && !outside_ ? std::optional{to} : std::nullopt;
        const bool let = filter_ == Filter::any || (filter_ == Filter::port && open->second.contains(from))
                         || (filter_ == Filter::address && std::ranges::any_of(open->second, [&](const Endpoint& one) { return one.address == from.address; }));
        return let ? std::optional{inside_.at(to.port)} : std::nullopt;
    }
};

class Net {
    struct One {
        std::chrono::steady_clock::time_point when;
        std::uint64_t                         n;
        std::vector<std::byte>                bytes;
        Endpoint                              from;
        bool operator>(const One& other) const { return std::tie(when, n) > std::tie(other.when, other.n); }
    };
    struct Box {
        std::condition_variable                                    changed;
        std::priority_queue<One, std::vector<One>, std::greater<>> waits;
        bool                                                       woken { false };
        std::shared_ptr<Router>                                    behind;
    };

public:
    explicit Net(Weather weather = {}) : weather_(weather) {}

    // What one has of the network at an address: datagrams, as a system has them.
    class Place {
    public:
        Place(Net& net, Endpoint is, std::shared_ptr<Box> box) : net_(net), is_(is), box_(std::move(box)) {}
        ~Place() {
            const std::scoped_lock held{net_.lock_};
            net_.all_.erase(is_);
        }
        Endpoint here() const { return is_; }
        void send(const Endpoint& to, std::span<const std::byte> bytes) { net_.carries(*this, to, bytes); }
        std::optional<std::size_t> receive(std::span<std::byte> into, Endpoint& from, std::chrono::nanoseconds most) {
            using Clock = std::chrono::steady_clock;
            std::unique_lock held{net_.lock_};
            const auto until = Clock::now() + most;
            for (;;) {
                const auto now = Clock::now();
                if (!box_->waits.empty() && box_->waits.top().when <= now) {
                    const auto one = box_->waits.top();
                    box_->waits.pop();
                    const auto size = std::min(one.bytes.size(), into.size());
                    std::ranges::copy_n(one.bytes.begin(), static_cast<std::ptrdiff_t>(size), into.begin());
                    from = one.from;
                    return size;
                }
                if (std::exchange(box_->woken, false) || now >= until) return std::nullopt;
                box_->changed.wait_until(held, box_->waits.empty() ? until : std::min(until, box_->waits.top().when));
            }
        }
        void wake() {
            const std::scoped_lock held{net_.lock_};
            box_->woken = true;
            box_->changed.notify_all();
        }

    private:
        friend class Net;
        Net&                 net_;
        Endpoint             is_;
        std::shared_ptr<Box> box_;
    };

    std::unique_ptr<Place> at(const Endpoint& where, std::shared_ptr<Router> behind = {}) {
        const std::scoped_lock held{lock_};
        auto& box = all_[where];
        box         = std::make_shared<Box>();
        box->behind = std::move(behind);
        return std::make_unique<Place>(*this, where, box);
    }
    std::atomic<std::uint64_t> sent { 0 }, lost { 0 };

private:
    // Whom it is for, and as whom the sender is seen there.
    void carries(const Place& by, const Endpoint& to, std::span<const std::byte> bytes) {
        using Clock = std::chrono::steady_clock;
        const std::scoped_lock held{lock_};
        ++sent;
        if (std::uniform_real_distribution<>{0, 1}(any_) < weather_.loss) return void(++lost);
        auto from = by.is_;
        auto at   = all_.find(to);
        const auto& home = by.box_->behind;
        if (!(home && at != all_.end() && at->second->behind == home)) {    // it leaves its home
            if (home) from = home->out(by.is_, to);
            if (at != all_.end() && at->second->behind && at->second->behind->outside_) at = all_.end();    // an address of a home is none outside
            if (at != all_.end() && at->second->behind && !at->second->behind->in(to, from)) at = all_.end();
            if (at == all_.end())
                for (const auto& [where, box] : all_)
                    if (box->behind && box->behind->outside_ == to.address && box->behind != home)
                        if (const auto inside = box->behind->in(to, from)) {
                            at = all_.find(*inside);
                            break;
                        }
        }
        if (at == all_.end()) return void(++lost);
        auto leaves = Clock::now();
        if (weather_.rate > 0) {
            auto& busy = busy_[by.is_];
            busy = std::max(busy, leaves) + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(static_cast<double>(bytes.size()) / weather_.rate));
            if (busy - leaves > std::chrono::milliseconds{100}) return void(++lost);    // it does not wait for longer: the buffer is full
            leaves = busy;
        }
        at->second->waits.push({leaves + weather_.delay, ++n_, {bytes.begin(), bytes.end()}, from});
        at->second->changed.notify_all();
    }

    Weather                                                  weather_;
    std::mutex                                               lock_;
    std::map<Endpoint, std::shared_ptr<Box>>                 all_;
    std::map<Endpoint, std::chrono::steady_clock::time_point> busy_;    // until when what each sent is on its way out
    std::mt19937                                             any_ { 7 };
    std::uint64_t                                            n_ { 0 };
};

}  // namespace luban::oferry::testing

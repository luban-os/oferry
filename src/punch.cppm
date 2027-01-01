// luban.oferry.punch: how two nodes that are each behind a router find a way between them (openferry 5.10): each sends checks, which are STUN requests,
// to the addresses the other said, from the socket its datagrams go by, and answers those of the other. A router lets in what comes from where something
// was sent to, so the checks of each open the way for those of the other. What is proved by a secret they told one another over a path.
export module luban.oferry.punch;

import std;
export import luban.oferry.stun;
export import openferry;

export namespace luban::oferry {

using std::chrono::milliseconds;

class Punch {
public:
    // `answers`: others come here, and are told where they are seen, whoever they are (5.9). `over` outlives this.
    Punch(Udp& over, bool answers);
    ~Punch();

    // A datagram that is none of QUIC's, and from where it came.
    void                  heard(std::string_view datagram, const Endpoint& from);
    // Where others see this socket: each of those that are asked and answer within `most` says one address.
    std::vector<Endpoint> seen_at(std::span<const Endpoint> by, milliseconds most, std::stop_token enough = {});

    // One go at another node: from when it is begun until the last of it is let go, what the other asks with `secret` is answered.
    struct Go;
    std::shared_ptr<Go>   go(std::string secret, std::vector<Endpoint> theirs);
    // Checks go to each address, more seldom each time, until one is answered: that one. Nothing after `most`, or where `enough` says so.
    std::optional<Endpoint> check(Go& go, milliseconds most, std::stop_token enough = {});

    struct Impl;

private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace luban::oferry

module :private;

import mcpplibs.mwrap.libsodium;

namespace luban::oferry {

namespace {

using Clock = std::chrono::steady_clock;

constexpr auto kAgain = std::chrono::milliseconds{100};    // after the first check of an address; twice as long after each, up to 16 times this

stun::Id some_transaction() {
    stun::Id out {};
    static_cast<void>(sodium_init());
    randombytes_buf(out.data(), out.size());
    return out;
}
std::string_view text_of(std::span<const std::byte> bytes) { return {reinterpret_cast<const char*>(bytes.data()), bytes.size()}; }

}  // namespace

struct Punch::Go {
    struct Address {
        Endpoint          at;
        int               sent { 0 };
        Clock::time_point next {};
    };
    std::string                 secret;
    std::vector<Address>        theirs;
    std::map<stun::Id, Endpoint> asked;       // by the transaction of each check
    std::optional<Endpoint>     answered;

    // One more address of the other, which a check of it showed; within bounds.
    void also(const Endpoint& at) {
        if (theirs.size() < 2 * openferry::addresses && std::ranges::none_of(theirs, [&](const Address& one) { return one.at == at; })) theirs.push_back({at});
    }
};

struct Punch::Impl {
    Udp&                                               udp;
    bool                                               answers;
    std::mutex                                         lock;
    std::condition_variable_any                        changed;
    std::map<std::string, std::weak_ptr<Go>>           goes;       // by the name of the secret
    std::map<stun::Id, std::optional<Endpoint>>        queries;

    void send(const Endpoint& to, std::string_view datagram) { udp.send(to, std::as_bytes(std::span{datagram})); }
    std::shared_ptr<Go> of(const std::string& name) {
        const auto it = goes.find(name);
        return it == goes.end() ? nullptr : it->second.lock();
    }
    void heard(std::string_view datagram, const Endpoint& from) {
        const auto message = stun::read(datagram);
        if (!message) return;
        const std::scoped_lock held{lock};
        if (message->asks) {
            const auto one = message->username.empty() ? nullptr : of(message->username);
            if (!message->username.empty() && !one) return;
            if (!one && !answers) return;
            const auto back = stun::answer(datagram, from, one ? one->secret : std::string{});
            if (!back) return;
            send(from, *back);
            if (one) one->also(from);    // it is seen from there: a check goes back
        } else if (const auto query = queries.find(message->id); query != queries.end()) {
            query->second = message->seen;
        } else {
            for (const auto& weak : goes | std::views::values)
                if (const auto one = weak.lock(); one && one->asked.contains(message->id) && stun::proves(datagram, one->secret)) one->answered = from;
        }
        changed.notify_all();
    }
};

Punch::Punch(Udp& over, bool answers) : impl_(std::make_unique<Impl>(over, answers)) {}
Punch::~Punch() = default;

void Punch::heard(std::string_view datagram, const Endpoint& from) { impl_->heard(datagram, from); }

std::vector<Endpoint> Punch::seen_at(std::span<const Endpoint> by, milliseconds most, std::stop_token enough) {
    auto&                 of = *impl_;
    std::vector<stun::Id> ids;
    std::unique_lock      held{of.lock};
    for (std::size_t i = 0; i < by.size(); ++i) of.queries.emplace(ids.emplace_back(some_transaction()), std::nullopt);
    const auto all = [&] { return std::ranges::all_of(ids, [&](const stun::Id& id) { return of.queries.at(id).has_value(); }); };
    // Asked once more halfway: one of the two may be lost.
    for (const auto until = Clock::now() + most; const auto half : {Clock::now() + most / 2, until}) {
        for (std::size_t i = 0; i < by.size(); ++i)
            if (!of.queries.at(ids[i])) of.send(by[i], stun::request(ids[i]));
        of.changed.wait_until(held, enough, half, all);
    }
    std::vector<Endpoint> out;
    for (const auto& id : ids) {
        if (const auto& seen = of.queries.at(id); seen && !std::ranges::contains(out, *seen)) out.push_back(*seen);
        of.queries.erase(id);
    }
    return out;
}

std::shared_ptr<Punch::Go> Punch::go(std::string secret, std::vector<Endpoint> theirs) {
    auto one    = std::make_shared<Go>();
    one->secret = std::move(secret);
    for (const auto& at : theirs | std::views::take(openferry::addresses)) one->also(at);
    const std::scoped_lock held{impl_->lock};
    std::erase_if(impl_->goes, [](const auto& each) { return each.second.expired(); });
    impl_->goes.insert_or_assign(stun::name_of(one->secret), one);
    return one;
}

std::optional<Endpoint> Punch::check(Go& go, milliseconds most, std::stop_token enough) {
    auto&            of = *impl_;
    const auto       name = stun::name_of(go.secret);
    std::unique_lock held{of.lock};
    for (const auto until = Clock::now() + most; !go.answered && Clock::now() < until && !enough.stop_requested();) {
        auto next = until;
        for (auto& address : go.theirs) {
            if (address.sent >= openferry::checks) continue;
            if (address.next <= Clock::now()) {
                const auto id = some_transaction();
                go.asked.emplace(id, address.at);
                of.send(address.at, stun::request(id, name, go.secret));
                address.next = Clock::now() + kAgain * (1 << std::min(address.sent++, 4));
            }
            next = std::min(next, address.next);
        }
        // Woken as well where one answers, and where a check shows another address.
        const auto size = go.theirs.size();
        of.changed.wait_until(held, enough, next, [&] { return go.answered || go.theirs.size() != size; });
    }
    return go.answered;
}

}  // namespace luban::oferry

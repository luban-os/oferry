// luban.oferry.ferry: a node of openferry: what others ask it over a path, letters that go their way until somebody took
// them, and those that wait at its inboxes for it. It reads the bytes of strangers, so it holds no key and opens no letter:
// what it needs of the system it is in is one interface, `System`.
export module luban.oferry.ferry;

import std;
export import luban.oferry.contacts;
export import luban.oferry.letters;
export import luban.oferry.pairing;
export import luban.oferry.tcp;
export import luban.oferry.udp;

export namespace luban::oferry {

// The nodes of one owner (openferry 2.3), and what they know each other by on a link.
struct Domain {
    std::vector<std::string> nodes;
    std::optional<Bytes32>   secret;
};
// What became of a letter that came to its receiver: taken; or it was sealed with a key that is no more, and `card` is the newest.
struct Given {
    bool        took { false };
    std::string card;
};
struct Content {
    std::uint64_t                size { 0 };
    std::function<std::string()> next;    // a piece after another; empty: there is no more
};

class System {
public:
    virtual ~System() = default;
    virtual std::int64_t                    now() = 0;                                  // milliseconds since 1970
    virtual std::string                     node() = 0;                                 // the name of this one
    virtual std::vector<std::string>        subjects() = 0;                             // of this system, the node among them
    virtual std::string                     card(std::string_view subject) = 0;         // the newest; empty: it is none of this system
    virtual std::optional<oself::Statement> sign(std::string_view subject, oself::Statement what) = 0;
    virtual Domain                          domain() = 0;
    // The nodes that came with the card of the one this node is said to be of, while the owner's word of them did not come yet: they
    // are found on a link by that (openferry 10.4).
    virtual std::vector<std::string>        expects() { return {}; }
    // One of its own is not where it was: it is to be asked for on the link. And one was found there.
    virtual void                            seeks() {}
    virtual void                            found(std::string_view) {}
    virtual std::vector<std::string>        inbox() = 0;                                // the nodes that take letters for those here
    // Whether letters to somebody of another system are kept here, and whether one node is joined to another.
    virtual bool                            takes(std::string_view subject) = 0;
    virtual bool                            relays(std::string_view from, std::string_view to) = 0;
    // A letter to a subject of this system, by the node it came from.
    virtual Given                           given(const Letter& letter, std::string_view from) = 0;
    // One this system wrote: it lies where its receiver looks; or it is to be sealed again, by the newest card; or, without a
    // card, its time is over and nobody took it.
    virtual void                            went(const Letter&, std::string_view) {}
    virtual void                            stays(const Letter&, std::string_view) {}
    // Whether another node may learn the addresses this one is at, to come to it directly (openferry 5.10).
    virtual bool                            shows(std::string_view node) { return std::ranges::contains(domain().nodes, node); }
    // For a node that asks: what goes with a statement, and the bus of this system. Nothing: it is not for that one.
    virtual std::optional<Content>          content(std::string_view, std::string_view) { return std::nullopt; }
    virtual std::function<void(Way)>        bus(std::string_view) { return {}; }
};

struct Bounds {
    std::size_t   contacts { openferry::contacts }, given { 100 };    // of the second: cards nobody asked for
    milliseconds  silent { openferry::silent };                        // whom nothing passed with for so long is forgotten
    std::size_t   letters { openferry::letters };
    std::uint64_t room { openferry::room };
    std::size_t   paths { 256 };                                       // that others opened, at a time; a quarter of them by one
    milliseconds  opens { std::chrono::seconds{10} }, answers { std::chrono::seconds{30} };
    // A letter nobody took is tried again, doubling to `seldom`: soon at first, for a node that was met a moment ago may not have been told
    // yet for whom it is to keep some.
    milliseconds  again { std::chrono::seconds{2} }, seldom { std::chrono::hours{1} };
    milliseconds  looks { std::chrono::minutes{1} };                                      // between looks at what is over
    milliseconds  settles { std::chrono::minutes{10} };                                   // after a start, and after the clock was set, nothing is over for so long
    milliseconds  direct_again { std::chrono::minutes{1} };                               // between two goes at a direct way to a node
};

class Ferry {
public:
    Ferry(std::filesystem::path root, System& system, std::vector<std::unique_ptr<Maker>> makers, Bounds bounds = {});
    ~Ferry();

    // Somebody opened it: who they are and what for is seen to on a thread of its own.
    void                                    came(Way raw);
    // Datagrams at a port (openferry 5.8), by which nodes are reached directly where no TCP connection can be made. `answers`: others come there
    // too, and whoever asks is told where it is seen (5.9). Given once; without it every path is over a maker.
    void                                    datagrams(std::unique_ptr<Udp> at, bool answers);
    // Where one of the domain says that it listens (`Link`).
    void                                    heard(std::string at);
    // Whether a node of the domain was found nowhere yet; and those that were found on the link, or where a person said, also before a start.
    bool                                    lacks() const;
    std::vector<std::string>                nearby() const;

    // This node pairs from now on, or no more: what was before is ended. And somebody listens there who may be the other: one who said so on
    // the link, or one whose address a person `gave`: that is gone to again until something is settled there, for the other may begin later.
    void                                    pairs(std::shared_ptr<Pairing> pairing);
    void                                    meets(std::string at, bool gave = false);

    // The newest card of somebody, asked for where they can be; nothing: they are not known, and nobody asked knew them.
    std::optional<oself::Known>             ask(std::string_view name);
    // A letter goes its way until somebody took it or its time is over. False: there is no room for it.
    bool                                    send(const Letter& letter);
    // A path to a node for one thing, by whichever way there is to it first; its newest card is asked for beside that. Else why there is
    // none, in a line.
    std::expected<Way, std::string>         open(std::string_view node, openferry::For what, Json more = Json::object());
    // What goes with a statement, by its digest, which is checked: `into` gets it piece by piece.
    std::expected<void, std::string>        fetch(std::string_view node, std::string_view digest, std::uint64_t most, const std::function<bool(std::string_view)>& into);
    // The cards of somebody and of the nodes of their inbox, as they are given to others.
    std::string                             cards_of(std::string_view name);

    // Cards, inboxes, subjects, or where this node is have changed: what waits is tried at once.
    void                                    changed();
    Contacts&                               contacts();
    // `node`: which one said `why`, a word of `openferry::no`; `away`: it was not reached. Without one nobody is known who takes it.
    struct Why {
        std::string node, why;
    };
    // How a node is reached now, the best of the paths to it first: at an address; by datagrams, directly; through a node. And how long a word to
    // it and one back take.
    enum class By : std::uint8_t { direct, datagrams, relayed };
    struct Reached {
        By                        by { By::direct };
        std::string               relay;    // the node it is reached through, where it is relayed
        std::chrono::microseconds round {};
    };
    struct Stands {
        std::size_t waiting { 0 }, kept { 0 }, paths { 0 }, contacts { 0 };    // letters that wait to go; that wait for others
        std::vector<std::string> inboxes;                                         // where this node waits now
        std::map<std::string, Why> why;                                           // by whom a letter is to: what became of it when it was tried last
        std::map<std::string, milliseconds> clocks;                               // the nodes there is no path to for that, and how far theirs is ahead
        std::map<std::string, Reached> reaches;                                    // the nodes there is a path to now
    };
    Stands                                  stands() const;

    struct Impl;

private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace luban::oferry

module :private;

import mcpplibs.mwrap.libsodium;
import mcpplibs.os.net;
import luban.oferry.punch;
import luban.oferry.quic;

namespace luban::oferry {

namespace {

using Clock = std::chrono::steady_clock;
namespace no = openferry::no;
namespace net = mcpplibs::os::net;
using By = Ferry::By;

constexpr std::size_t kAtATime = 64;      // letters in one answer
constexpr std::size_t kAsked = 8;         // nodes a question is passed on to
constexpr int         kPassedOn = 30;     // questions a minute one node has passed on
constexpr std::size_t kCarriers = 16;
constexpr auto        kIdle = std::chrono::seconds{60};
constexpr auto        kCold = std::chrono::seconds{60};     // an address that did not answer is tried after the others for so long
constexpr auto        kSoon = std::chrono::seconds{3};      // over a path that was open already: it may have gone with the network it was on
constexpr auto        kMeetsAgain = std::chrono::seconds{1};    // between two goes at an address a person gave
constexpr auto        kSeeks = std::chrono::seconds{2};     // one that is asked for on the link answers within this, or is not there
constexpr auto        kClocks = std::chrono::minutes{10};   // so long a node whose clock was another is known by that: who waits asks more often
constexpr auto        kSlept = std::chrono::seconds{30};    // the clock went on by so much more than this program did, or by less: it was set
constexpr auto        kSeen = std::chrono::milliseconds{600};    // so long is waited to be told where this node is seen
constexpr std::size_t kServers = 4, kAddresses = 8;              // asked where this node is seen; and of those it was come to at lately, kept
const std::string     kOn {"\0\0", 2};    // with which a stream begins that a path goes on over, and what each side says of it then (openferry 5.11)

// Every stream there is, so that all of them can be ended at once.
class Streams {
public:
    void add(Stream* one) {
        const std::scoped_lock held{lock_};
        all_.insert(one);
        if (over_) one->end();
    }
    void drop(Stream* one) {
        const std::scoped_lock held{lock_};
        all_.erase(one);
    }
    void end() {
        const std::scoped_lock held{lock_};
        over_ = true;
        for (auto* one : all_) one->end();
    }

private:
    std::mutex        lock_;
    std::set<Stream*> all_;
    bool              over_ { false };
};

class Seen final : public Stream {
public:
    Seen(Way of, std::shared_ptr<Streams> by) : of_(std::move(of)), by_(std::move(by)) { by_->add(of_.get()); }
    ~Seen() override { by_->drop(of_.get()); }
    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override { return of_->read(into, most); }
    bool write(std::string_view bytes) override { return of_->write(bytes); }
    void end() override { of_->end(); }
    std::string here() const override { return of_->here(); }

private:
    Way                      of_;
    std::shared_ptr<Streams> by_;
};

// Threads that end by themselves; whoever ends the crew has ended what they wait for.
class Crew {
public:
    ~Crew() { join(); }
    // False: it is over, and nothing is started.
    bool start(std::function<void()> does) {
        const std::scoped_lock held{lock_};
        std::erase_if(all_, [](const One& one) { return one.over->load(); });
        if (closed_) return false;
        auto over = std::make_shared<std::atomic<bool>>(false);
        all_.push_back({over, std::jthread{[over, does = std::move(does)] {
            // Each is about one other, who may be a stranger: what cannot be gone on with there ends that, and not the program.
            try { does(); } catch (const std::exception&) {}
            over->store(true);
        }}});
        return true;
    }
    void join() {
        std::list<One> all;
        {
            const std::scoped_lock held{lock_};
            closed_ = true;
            all.swap(all_);
        }
    }

private:
    struct One {
        std::shared_ptr<std::atomic<bool>> over;
        std::jthread                       thread;
    };
    std::mutex     lock_;
    std::list<One> all_;
    bool           closed_ { false };
};

// A path for letters this node opened, kept for a moment for what is asked next.
struct Asks {
    std::mutex        lock;
    Lines             lines;
    Clock::time_point used { Clock::now() };
    bool              old { false };    // something was asked over it
    explicit Asks(Way way) : lines(std::move(way)) {}
};

// Where the two sides of a relay meet.
struct Meeting {
    std::string             node;    // whom it is for
    std::mutex              lock;
    std::condition_variable met;
    Way                     other;
    bool                    over { false };
};

struct Due {
    Clock::time_point next {};
    milliseconds      rest { 0 };
    Ferry::Why        why;    // it did not go
};

// How a path came to be: at an address, by datagrams over the connection `on`, or through the node `relay`.
struct Came {
    By          by { By::direct };
    std::string relay;
    Quic::Conn  on { 0 };
};
struct Won {
    std::unique_ptr<Path> path;
    Came                  how;
};
// A path there is, for as long as it is: what it goes by, and whether this node opened it.
struct Held {
    std::weak_ptr<Course>     course;
    std::string               node;
    Came                      how;
    bool                      opened { false }, moving { false };    // the second: it goes on over another stream, or did
    std::chrono::microseconds round {};
};
// What another node can be sent datagrams at: a port of one computer.
bool can_be_sent_to(const Endpoint& at) {
    if (at.port == 0 || at.address.is_unspecified() || at.address.is_link_local()) return false;
    const auto first = at.address.bytes().front();
    return at.address.is_v4() ? first < 224 : first != 0xff;
}
// The addresses another says it is at, as far as they can be used: its word, so within bounds. One of this computer is of use where this node
// has such a one as well.
std::vector<Endpoint> addresses_in(const Json& said, const std::vector<std::string>& ours) {
    const bool local = std::ranges::any_of(ours, [](const std::string& one) { const auto at = Endpoint::parse(one); return at && at->address.is_loopback(); });
    std::vector<Endpoint> out;
    const auto            at = said.is_object() ? said.find("at") : said.end();
    if (at == said.end() || !at->is_array()) return out;
    for (const auto& one : *at) {
        if (out.size() >= openferry::addresses || !one.is_string() || one.get<std::string>().size() > 64) continue;
        const auto is = Endpoint::parse(one.get<std::string>());
        if (is && can_be_sent_to(*is) && (local || !is->address.is_loopback())) out.push_back(*is);
    }
    return out;
}

Json yes() { return {{"ok", true}}; }
Json refuses(std::string_view why) { return {{"no", why}}; }
bool is_yes(const std::optional<Json>& answer) { return answer && is_so(*answer, "ok"); }

std::string some_id() {
    oself::ready();
    std::array<unsigned char, 16> bytes {};
    randombytes_buf(bytes.data(), bytes.size());
    return oself::hex(bytes);
}

// The first card of a text and the statements after the cards.
struct Read {
    std::vector<oself::Statement> cards, rest;
};
std::optional<Read> read_text(std::string_view text) {
    auto all = oself::read_all(text);
    if (!all) return std::nullopt;
    Read out;
    for (auto& s : *all) (s.kind == openself::kind::card && out.rest.empty() ? out.cards : out.rest).push_back(std::move(s));
    return out;
}

}  // namespace

struct Ferry::Impl {
    System&                              system;
    Bounds                               bounds;
    std::vector<std::unique_ptr<Maker>>  makers;
    std::string                          self;
    Proof                                proof;
    Contacts                             contacts;
    std::shared_ptr<Streams>             streams { std::make_shared<Streams>() };

    mutable std::mutex                   lock;    // of what follows, to `crew`
    std::condition_variable              wakes;
    bool                                 over { false };
    Post                                 kept, out;    // for others; on its way
    std::map<std::string, Due>           due;          // `<name>/<digest>` of what is on its way
    std::set<std::string>                carried;      // the names whose letters are being carried now
    std::map<std::string, std::shared_ptr<Lines>, std::less<>>    waiters;     // the nodes that wait here
    std::map<std::string, std::set<std::string>, std::less<>>     takers;      // by whom the letters of a subject are fetched
    std::map<std::string, std::shared_ptr<Meeting>, std::less<>>  meetings;
    std::map<std::string, std::shared_ptr<Asks>, std::less<>>     asks;
    std::map<std::string, std::string, std::less<>>               near;        // where one of the domain listens on this link
    std::map<std::string, Clock::time_point, std::less<>>         cold;        // addresses that did not answer, and when
    std::multimap<std::string, Clock::time_point, std::less<>>    tried;       // those that are being tried, and since when
    std::map<std::string, std::set<std::string>, std::less<>>     fetched;     // for whom letters were asked for, by the node that keeps them
    std::map<std::string, std::weak_ptr<Stream>, std::less<>>     holds;       // the paths on which this node waits
    std::map<std::string, std::size_t, std::less<>>               paths;       // that others opened, by whom
    std::map<std::string, std::size_t>                            nobody_yet;  // of those by datagrams, which proved nothing so far, by address
    std::map<std::string, std::pair<Clock::time_point, int>, std::less<>> passed_on;
    std::map<std::string, std::pair<milliseconds, Clock::time_point>, std::less<>> clocks;    // the nodes whose are another, by how much, and when that was seen
    std::set<std::string>                waits_at, waiting;                    // inboxes: seen to; where the wait stands
    std::uint64_t                        changes { 0 };
    std::shared_ptr<Pairing>             pairing;
    std::map<std::string, std::shared_ptr<Pairing>> meeting;                    // where a path to pair by is being opened, or stands, and for which
    std::vector<Held>                    standing;                              // the paths there are
    std::map<std::string, Quic::Conn, std::less<>>        datagrams_to;          // the connection to a node by datagrams
    std::map<std::string, Clock::time_point, std::less<>> sought_direct;         // when a direct way to a node was sought last
    std::map<std::string, std::string, std::less<>>       through_which;         // and through which node that was said
    std::set<std::string, std::less<>>   answers_direct;                        // the nodes whose direct way is being tried here
    std::deque<net::address>             ours_lately;                           // the addresses this node was come to at, or went from
    std::unique_ptr<Punch>               punch;                                 // with `quic`, and set once: both or neither
    std::unique_ptr<Quic>                quic;

    std::stop_source                     ends;
    Crew                                 crew;
    std::jthread                         carries;

    Impl(std::filesystem::path root, System& system, std::vector<std::unique_ptr<Maker>> makers, Bounds bounds)
        : system(system), bounds(bounds), makers(std::move(makers)), self(system.node()),
          proof(self, [&system, name = self] { return system.card(name); }, [&system, name = self](oself::Statement s) { return system.sign(name, std::move(s)); }),
          contacts(root / "contacts", bounds.contacts, bounds.given, bounds.silent), kept(root / "kept", bounds.letters, bounds.room), out(root / "out", bounds.letters, bounds.room) {
        carries = std::jthread{[this] { see_to_all(); }};
    }
    ~Impl() {
        {
            const std::scoped_lock held{lock};
            over = true;
            if (pairing) pairing->end();
            for (auto& m : meetings | std::views::values) {
                const std::scoped_lock its{m->lock};
                m->over = true;
                m->met.notify_all();
            }
        }
        wakes.notify_all();
        ends.request_stop();
        streams->end();
        crew.join();
        carries.join();
        quic.reset();    // before what it tells of is gone
    }

    Way  seen(Way of) { return std::make_unique<Seen>(std::move(of), streams); }
    bool is_over() const {
        const std::scoped_lock held{lock};
        return over;
    }
    // Whether nothing ended it, for so long.
    bool rests(milliseconds most) {
        std::unique_lock held{lock};
        const auto from = changes;
        wakes.wait_for(held, most, [&] { return over || changes != from; });
        return !over;
    }

    // ── reaching a node ─────────────────────────────────────────────

    // The first of several that gives something. Each is begun a moment after the one before it, or as soon as all of those have
    // failed: one that does not answer keeps nobody waiting. Else why the last of them did not.
    template <class T>
    using Tries = std::vector<std::function<std::expected<T, std::string>()>>;
    template <class T>
    std::expected<T, std::string> first_of(Tries<T> tries, std::string why) {
        if (tries.size() == 1) return tries.front()();
        struct Race {
            std::mutex               lock;
            std::condition_variable  done;
            std::optional<T>         won;
            std::vector<std::string> whys;
            std::size_t              failed { 0 };
        };
        const auto       race = std::make_shared<Race>();
        std::unique_lock held{race->lock};
        race->whys.resize(tries.size());
        for (std::size_t i = 0; i < tries.size() && !race->won; ++i) {
            const auto goes = crew.start([race, i, does = std::move(tries[i])] {
                auto got = does();    // one that comes too late ends with this thread
                const std::scoped_lock held{race->lock};
                if (!got) ++race->failed, race->whys[i] = std::move(got.error());
                else if (!race->won) race->won = std::move(*got);
                race->done.notify_all();
            });
            if (!goes) return std::unexpected("this node is ending");
            const auto over = [&] { return race->won || race->failed == i + 1; };
            if (i + 1 < tries.size()) race->done.wait_for(held, openferry::later, over);
            else race->done.wait(held, over);
        }
        if (race->won) return std::move(*std::exchange(race->won, std::nullopt));
        return std::unexpected(race->whys.empty() ? std::move(why) : std::move(race->whys.back()));
    }

    // Where a node is found: on this link, where its card says, and where it was found last.
    std::vector<At> places(std::string_view node) {
        std::vector<At> out;
        {
            const std::scoped_lock held{lock};
            if (const auto it = near.find(node); it != near.end()) out.push_back({"tcp", it->second});
        }
        if (const auto known = contacts.find(node))
            if (const auto reach = read_reach(known->card().statement.body, system.now()))
                for (const auto& at : reach->at)
                    if (std::ranges::none_of(out, [&](const At& one) { return one.by == at.by && one.to == at.to; }) && std::ranges::any_of(makers, [&](const auto& m) { return m->by() == at.by; })) out.push_back(at);
        if (const auto last = contacts.where(node); !last.empty() && std::ranges::none_of(out, [&](const At& one) { return one.by == "tcp" && one.to == last; })) out.push_back({"tcp", last});
        return out;
    }
    bool is_cold(const std::string& at) {
        const std::scoped_lock held{lock};
        const auto now = Clock::now();
        if (const auto it = cold.find(at); it != cold.end() && now - it->second < kCold) return true;
        const auto it = tried.find(at);    // it says nothing to somebody else
        return it != tried.end() && now - it->second >= openferry::later / 2;
    }
    // Whether nothing says that it is to be reached: no address, or none that answered lately.
    bool is_cold_node(std::string_view node) { return std::ranges::all_of(places(node), [&](const At& at) { return is_cold(at.to); }); }

    // What a socket of IPv6 says of an IPv4 address is that one.
    void was_at(const Stream& way) {
        const auto parsed = net::address::parse(way.here());
        if (!parsed) return;
        auto address = *parsed;
        if (const auto b = address.bytes(); address.is_v4_mapped()) address = net::address::v4(b[12], b[13], b[14], b[15]);
        const std::scoped_lock held{lock};
        std::erase(ours_lately, address);
        ours_lately.push_front(address);
        if (ours_lately.size() > kAddresses) ours_lately.pop_back();
    }

    std::expected<std::unique_ptr<Path>, std::string> at(const At& to, const std::string& node) {
        const auto maker = std::ranges::find(makers, to.by, [](const auto& m) { return m->by(); });
        auto       since = [&] { const std::scoped_lock held{lock}; return tried.emplace(to.to, Clock::now()); }();
        auto       way   = (*maker)->reach(to.to, bounds.opens, ends.get_token());
        {
            const std::scoped_lock held{lock};
            tried.erase(since);
            std::erase_if(cold, [now = Clock::now()](const auto& one) { return now - one.second > kCold; });
            if (way) cold.erase(to.to);
            else {
                cold.insert_or_assign(to.to, Clock::now());
                std::erase_if(near, [&](const auto& one) { return one.second == to.to; });    // it says so where it is there again
            }
        }
        if (!way) return std::unexpected(std::move(way.error()));
        was_at(**way);
        return over_it(seen(std::move(*way)), node);
    }
    using Paths = Tries<Won>;
    static std::expected<Won, std::string> won(std::expected<std::unique_ptr<Path>, std::string> path, Came how = {}) {
        if (!path) return std::unexpected(std::move(path.error()));
        return Won{std::move(*path), std::move(how)};
    }
    void add_direct(Paths& into, const std::string& node, bool colds) {
        for (auto& to : places(node))
            if (is_cold(to.to) == colds) into.push_back([this, to = std::move(to), node] { return won(at(to, node)); });
    }
    std::expected<std::unique_ptr<Path>, std::string> direct(std::string_view node) {
        Paths tries;
        for (const bool colds : {false, true}) add_direct(tries, std::string{node}, colds);
        if (tries.empty()) return std::unexpected("it does not say where it is");
        auto is = first_of(std::move(tries), {});
        if (!is) return std::unexpected(std::move(is.error()));
        return std::move(is->path);
    }
    // Over a stream of its own that one that both reach joins to one of that node's.
    std::expected<std::unique_ptr<Path>, std::string> through(const std::string& relay, const std::string& node) {
        auto to = opened(direct(relay), openferry::For::relay, {{"to", node}});
        if (!to) return std::unexpected(std::move(to.error()));
        return over_it(std::move(*to), node);
    }

    // Over a stream to it, or one that another node joined to one of that node's.
    std::expected<std::unique_ptr<Path>, std::string> over_it(Way way, const std::string& node) {
        auto path = open_path(std::move(way), proof, [&](const oself::Card& is) { return is.name() == node; }, system.now(), bounds.opens);
        if (!path) return std::unexpected(has_another_clock(path.error()));
        met((*path)->peer());
        return std::move(*path);
    }
    std::string has_another_clock(const NoPath& no) {
        if (no.node.empty()) return no.why;
        const bool known = contacts.find(no.node).has_value();    // what is kept of strangers has a bound
        const std::scoped_lock held{lock};
        std::erase_if(clocks, [now = Clock::now()](const auto& one) { return now - one.second.second > kClocks; });
        if (known) clocks.insert_or_assign(no.node, std::pair{no.ahead, Clock::now()});
        return std::string{openferry::no::clock};
    }
    bool is_by_clock(std::string_view node) const {
        const std::scoped_lock held{lock};
        const auto it = clocks.find(node);
        return it != clocks.end() && Clock::now() - it->second.second < kClocks;
    }
    std::unique_ptr<Path> answered(Way way, const Came& how, milliseconds most) {
        auto path = answer_path(std::move(way), proof, system.now(), most);
        if (!path) {
            static_cast<void>(has_another_clock(path.error()));
            return nullptr;
        }
        enters(**path, how, false);
        if (how.by == By::datagrams) reached((*path)->name(), how.on);
        return std::move(*path);
    }
    // By every way there is to it: it waits here; where it is; through one that both reach, where it takes its letters or one of this
    // node's own; where it says that it is now, for one of its own that is asked for on the link; where a newer card of it says so; and
    // where it did not answer lately.
    std::expected<Won, std::string> any_way(const std::string& node) {
        Paths tries;
        const auto own = system.domain().nodes;
        {
            const std::scoped_lock held{lock};
            if (waiters.contains(node)) tries.push_back([this, node]() -> std::expected<Won, std::string> {
                auto way = comes(node);
                return way ? won(over_it(std::move(way), node)) : std::unexpected(std::string{no::away});
            });
        }
        add_direct(tries, node, false);
        if (const auto on = datagrams_of(node))
            tries.push_back([this, node, on = *on]() -> std::expected<Won, std::string> {
                auto way = quic->open(on, bounds.opens, ends.get_token());
                if (!way) return std::unexpected(std::move(way.error()));
                return won(over_it(seen(std::move(*way)), node), {By::datagrams, {}, on});
            });
        std::vector<std::string> by;
        if (const auto known = contacts.find(node))
            if (const auto reach = read_reach(known->card().statement.body, system.now())) by = reach->inbox;
        by.append_range(system.inbox());
        by.append_range(own);
        // What one that both reach says of it tells more than that an address did not answer.
        const auto said = std::make_shared<std::pair<std::mutex, std::string>>();
        for (auto& relay : way(self, {}, by, {}))
            if (relay != node && !places(relay).empty()) tries.push_back([this, relay = std::move(relay), node, said]() -> std::expected<Won, std::string> {
                auto path = through(relay, node);
                if (path) return won(std::move(path), {By::relayed, relay});
                const std::scoped_lock held{said->first};
                said->second = path.error();
                return std::unexpected(std::move(path.error()));
            });
        if (std::ranges::contains(own, node)) tries.push_back([this, node] { return sought(node); });
        tries.push_back([this, node] { return asked(node); });
        add_direct(tries, node, true);
        auto                   path = first_of(std::move(tries), {});
        if (!path && is_by_clock(node)) return std::unexpected(std::string{no::clock});
        const std::scoped_lock held{said->first};
        if (!path && !said->second.empty()) return std::unexpected(said->second);
        return path;
    }
    std::expected<Won, std::string> asked(const std::string& node) {
        const auto was = places(node);
        if (!ask(node, openferry::turns)) return std::unexpected(std::string{no::away});
        Paths tries;
        for (auto& to : places(node))
            if (std::ranges::none_of(was, [&](const At& one) { return one.by == to.by && one.to == to.to; })) tries.push_back([this, to = std::move(to), node] { return won(at(to, node)); });
        return tries.empty() ? std::unexpected(std::string{no::away}) : first_of(std::move(tries), {});
    }
    std::expected<Won, std::string> sought(const std::string& node) {
        const auto where = [&] { const auto it = near.find(node); return it == near.end() ? std::string{} : it->second; };
        std::unique_lock held{lock};
        const auto was = where();
        held.unlock();
        system.seeks();
        held.lock();
        wakes.wait_for(held, kSeeks, [&] { return over || where() != was; });
        if (over || where() == was) return std::unexpected(std::string{no::away});
        const At now{"tcp", where()};
        held.unlock();
        return won(at(now, node));
    }
    // The path that was opened for whoever asked for one: it is held, and where it goes through another a direct way is sought.
    std::expected<std::unique_ptr<Path>, std::string> used(std::expected<Won, std::string> is) {
        if (!is) return std::unexpected(std::move(is.error()));
        enters(*is->path, is->how, true);
        if (is->how.by == By::relayed) wants_direct(is->path->name(), is->how.relay);
        return std::move(is->path);
    }

    // ── direct ways, and paths that go on over them (openferry 5.8 to 5.11) ──

    void datagrams(std::unique_ptr<Udp> at, bool answers) {
        auto punching = std::make_unique<Punch>(*at, answers);
        const std::scoped_lock held{lock};
        if (quic || over) return;
        punch = std::move(punching);
        quic  = std::make_unique<Quic>(std::move(at), Quic::Events{
            .comes  = [this](Way way, Quic::Conn on) { comes_in(std::move(way), {By::datagrams, {}, on}); },
            .other  = [this](std::string_view datagram, const Endpoint& from) { punch->heard(datagram, from); },
            .silent = [this](Quic::Conn on) { silent(on); }});
    }
    bool has_datagrams() const {
        const std::scoped_lock held{lock};
        return quic != nullptr;
    }
    // The connection to a node by datagrams, where there is one now.
    std::optional<Quic::Conn> datagrams_of(const std::string& node) {
        Quic::Conn on = 0;
        {
            const std::scoped_lock held{lock};
            const auto             it = datagrams_to.find(node);
            if (it == datagrams_to.end()) return std::nullopt;
            on = it->second;
        }
        if (quic->quality(on)) return on;
        const std::scoped_lock held{lock};
        if (const auto it = datagrams_to.find(node); it != datagrams_to.end() && it->second == on) datagrams_to.erase(it);
        return std::nullopt;
    }
    void enters(const Path& path, const Came& how, bool opened_here) {
        const std::scoped_lock held{lock};
        std::erase_if(standing, [](const Held& one) { return one.course.expired(); });
        standing.push_back({.course = path.course(), .node = path.name(), .how = how, .opened = opened_here, .moving = false, .round = path.round()});
    }
    // By datagrams this node reaches that one now, directly: what it opened through another goes on over that.
    void reached(const std::string& node, Quic::Conn on) {
        std::vector<std::shared_ptr<Course>> goes;
        {
            const std::scoped_lock held{lock};
            if (over) return;
            datagrams_to.insert_or_assign(node, on);
            for (auto& one : standing)
                if (one.opened && !one.moving && one.node == node && one.how.by == By::relayed)
                    if (auto course = one.course.lock()) one.moving = true, goes.push_back(std::move(course));
        }
        for (auto& course : goes) crew.start([this, course = std::move(course), on] { goes_over(course, on); });
    }
    // The stream begins with the token, which only the two can compute; what either says of it then lets the other know that it is taken up.
    void goes_over(const std::shared_ptr<Course>& course, Quic::Conn on) {
        const auto token = std::string{reinterpret_cast<const char*>(course->token().data()), course->token().size()};
        if (auto way = quic->open(on, bounds.opens, ends.get_token())) {
            Lines lines{seen(std::move(*way))};
            if (lines.write(kOn + token) && lines.bytes(kOn.size(), bounds.answers) == kOn && lines.write(kOn) && course->moves(lines.rest())) return moved(course, {By::datagrams, {}, on});
        }
        stays_put(course);
    }
    void goes_on(Lines& lines, const Came& how) {
        const auto token = lines.bytes(sizeof(Bytes32), bounds.answers);
        if (!token) return;
        std::shared_ptr<Course> course;
        std::string             node;
        {
            const std::scoped_lock held{lock};
            for (auto& one : standing)
                if (const auto is = one.course.lock(); is && !one.opened && !one.moving && sodium_memcmp(token->data(), is->token().data(), token->size()) == 0)
                    one.moving = true, course = is, node = one.node;
        }
        if (!course) return;
        if (!lines.write(kOn) || lines.bytes(kOn.size(), bounds.answers) != kOn || !course->moves(lines.rest())) return stays_put(course);
        moved(course, how);
        if (how.by == By::datagrams) reached(node, how.on);
    }
    // Over what it goes now; or it stayed where it was, and may be tried again.
    void moved(const std::shared_ptr<Course>& course, const Came& how) {
        const std::scoped_lock held{lock};
        for (auto& one : standing)
            if (one.course.lock() == course) one.how = {how.by, one.how.relay, how.on};
    }
    void stays_put(const std::shared_ptr<Course>& course) {
        const std::scoped_lock held{lock};
        for (auto& one : standing)
            if (one.course.lock() == course) one.moving = false;
    }
    // A path to it was opened through `relay`: over a direct connection it goes on where there is one, and else one is sought.
    void wants_direct(const std::string& node, const std::string& relay) {
        if (!has_datagrams() || !system.shows(node)) return;
        if (const auto on = datagrams_of(node)) return reached(node, *on);
        {
            const std::scoped_lock held{lock};
            const auto             now = Clock::now();
            through_which.insert_or_assign(node, relay);
            const auto [it, first] = sought_direct.try_emplace(node, now);
            if (!first && now - it->second < bounds.direct_again) return;
            it->second = now;
        }
        crew.start([this, node, relay] { seeks_direct(node, relay); });
    }
    // Nothing came over a connection that carries something: the network may have given one of the two another address. It is sought again.
    void silent(Quic::Conn on) {
        std::string node, relay;
        {
            const std::scoped_lock held{lock};
            const auto             it = std::ranges::find_if(datagrams_to, [&](const auto& one) { return one.second == on; });
            if (over || it == datagrams_to.end() || !through_which.contains(it->first)) return;
            node = it->first, relay = through_which.find(node)->second;
        }
        crew.start([this, node, relay] { seeks_direct(node, relay); });
    }
    // Where this node may be reached by datagrams: where those that relay for it see it, and the addresses it has.
    std::vector<std::string> addresses_here(const std::string& relay) {
        std::vector<std::string> ask = system.inbox();
        if (!relay.empty()) ask.insert(ask.begin(), relay);
        std::vector<Endpoint> by;
        for (const auto& node : ask)
            if (node != self)
                for (const auto& to : places(node)) {
                    const auto maker = std::ranges::find(makers, to.by, [](const auto& m) { return m->by(); });
                    for (const auto& one : (*maker)->datagrams(to.to))
                        if (by.size() < kServers && !std::ranges::contains(by, one)) by.push_back(one);
                }
        auto       all  = punch->seen_at(by, kSeen, ends.get_token());
        const auto mine = quic->over().here();
        all.push_back(mine);
        {
            const std::scoped_lock held{lock};
            for (const auto& address : ours_lately) all.push_back({address, mine.port});
        }
        std::vector<std::string> out;
        for (const auto& one : all)
            if (out.size() < openferry::addresses && can_be_sent_to(one) && !std::ranges::contains(out, one.to_string())) out.push_back(one.to_string());
        return out;
    }
    // Over a path through the relay, which proves both names: each says where it may be reached, and a secret; each then checks the other's
    // addresses, and whoever began connects to the one that answered (openferry 5.10).
    void seeks_direct(const std::string& node, const std::string& relay) {
        const auto ours = addresses_here(relay);
        auto       path = through(relay, node);
        if (!path || ours.empty()) return;
        std::array<unsigned char, 32> bytes {};
        oself::ready();
        randombytes_buf(bytes.data(), bytes.size());
        const auto secret = oself::hex(bytes);
        Lines      lines{std::move(*path)};
        const auto answer = lines.say({{"for", openferry::name_of(openferry::For::direct)}, {"at", ours}, {"secret", secret}}) ? lines.object(bounds.answers) : std::nullopt;
        if (!is_yes(answer)) return;
        const auto go    = punch->go(secret, addresses_in(*answer, ours));
        const auto found = punch->check(*go, openferry::checking, ends.get_token());
        if (!found) return;
        if (const auto on = datagrams_of(node)) return quic->is_at(*on, *found);    // what is under way goes there from now on
        if (const auto on = quic->connect(*found, bounds.opens, ends.get_token())) reached(node, *on);
    }
    void directs(Lines& lines, const std::string& peer, const Json& first, const std::string& relay) {
        const auto secret = oself::text_in(first, "secret");
        if (!has_datagrams() || !system.shows(peer) || !secret || !openself::is_digest(*secret)) return static_cast<void>(lines.say(refuses(no::unknown)));
        // One at a time for each: what one asks for is sent to addresses of its choosing.
        if (const std::scoped_lock held{lock}; !answers_direct.insert(peer).second) return static_cast<void>(lines.say(refuses(no::full)));
        answers(lines, peer, *secret, first, relay);
        const std::scoped_lock held{lock};
        answers_direct.erase(peer);
    }
    void answers(Lines& lines, const std::string& peer, const std::string& secret, const Json& first, const std::string& relay) {
        const auto ours = addresses_here(relay);
        const auto go   = punch->go(secret, addresses_in(first, ours));    // what it asks from now on is answered
        if (!lines.say({{"ok", true}, {"at", ours}})) return;
        if (const auto found = punch->check(*go, openferry::checking, ends.get_token()))
            if (const auto on = datagrams_of(peer)) quic->is_at(*on, *found);
        static_cast<void>(lines.line(openferry::checking));    // the other ends the path when it has what it needs
    }

    std::expected<Way, std::string> opened(std::expected<std::unique_ptr<Path>, std::string> path, openferry::For what, Json more) {
        if (!path) return std::unexpected(std::move(path.error()));
        const auto node = (*path)->name();
        Lines lines{std::move(*path)};
        Json  first {{"for", openferry::name_of(what)}};
        first.update(more);
        const auto answer = lines.say(first) ? lines.object(bounds.answers) : std::nullopt;
        if (const auto theirs = answer && word_in(*answer, "no") == no::clock ? oself::number_in(*answer, "now") : std::nullopt)
            return std::unexpected(has_another_clock({{}, node, milliseconds{*theirs - system.now()}}));
        if (!is_yes(answer)) return std::unexpected(answer ? oself::text_in(*answer, "no").value_or("it refuses") : std::string{"it did not answer"});
        return lines.rest();
    }

    void met(const oself::Card& peer) {
        static_cast<void>(contacts.take(peer.statement.text(), system.now()));
        contacts.passed(peer.name());
        {
            const std::scoped_lock held{lock};
            clocks.erase(peer.name());
        }
        if (std::ranges::contains(system.domain().nodes, peer.name())) contacts.keep(peer.name(), true);
    }

    // ── what this node asks another ─────────────────────────────────

    // `was`: one that did not do any more; it is none from then on.
    std::shared_ptr<Asks> asks_to(std::string_view node, const std::shared_ptr<Asks>& was) {
        {
            const std::scoped_lock held{lock};
            const auto it = asks.find(node);
            if (it != asks.end() && it->second != was) return it->second;
            if (it != asks.end()) asks.erase(it);
        }
        auto way = opened(direct(node), openferry::For::letters, Json::object());
        if (!way) return nullptr;
        auto one = std::make_shared<Asks>(std::move(*way));
        const std::scoped_lock held{lock};
        return asks.insert_or_assign(std::string{node}, one).first->second;
    }

    // `does` has the path for itself, and so long for the first answer; it gives nothing where the path had ended, and is done again over
    // a new one then. Where one that was open already says nothing, the network it was on may be gone: what waits there begins anew too.
    template <class T>
    std::optional<T> over_letters(std::string_view node, const std::function<std::optional<T>(Lines&, milliseconds)>& does) {
        std::shared_ptr<Asks> was;
        for (int i = 0; i < 2; ++i) {
            const auto one = asks_to(node, was);
            if (!one) return std::nullopt;
            const std::scoped_lock held{one->lock};
            const bool             old = std::exchange(one->old, true);
            one->used = Clock::now();
            if (auto done = does(one->lines, old ? std::min<milliseconds>(kSoon, bounds.answers) : bounds.answers)) return done;
            if (is_over() || !old) return std::nullopt;
            waits_anew(node);
            was = one;
        }
        return std::nullopt;
    }
    std::optional<Json> question(std::string_view node, const Json& asked, std::string_view after = {}) {
        return over_letters<Json>(node, [&](Lines& lines, milliseconds most) -> std::optional<Json> {
            if (!lines.say(asked) || (!after.empty() && !lines.write(after))) return std::nullopt;
            return lines.object(most);
        });
    }
    void waits_anew(std::string_view node) {
        std::shared_ptr<Stream> on;
        {
            const std::scoped_lock held{lock};
            if (const auto it = holds.find(node); it != holds.end()) on = it->second.lock();
        }
        if (on) on->end();
    }

    std::string with_nodes(std::string card) {
        const auto is = card.empty() ? oself::Result<oself::Statement>{std::unexpected(openself::Fault::malformed)} : oself::read(card);
        const auto reach = is ? read_reach(is->body, system.now()) : Result<Reach>{std::unexpected(Fault::malformed)};
        if (!reach) return card;
        for (const auto& name : reach->inbox) {
            if (is->from == name) continue;
            if (auto own = system.card(name); !own.empty()) card += own;
            else if (const auto known = contacts.find(name)) card += known->card().statement.text();
        }
        return card;
    }

    // The cards of an answer: whom it was asked of, and the nodes of its inbox.
    // `by`: it was not asked, and says this of one that is not known by anything else.
    bool learn(std::string_view name, std::string_view text, std::string_view by = {}) {
        const auto read = read_text(text);
        if (!read || read->cards.empty() || read->cards.front().from != name) return false;
        const auto now = system.now();
        const auto took = contacts.take(read->cards.front().text(), now, contacts.find(name) ? std::string_view{} : by);
        if (!took) return false;
        const auto reach = read_reach(read->cards.front().body, now);
        for (const auto& card : read->cards | std::views::drop(1))
            if (reach && std::ranges::contains(reach->inbox, card.from)) static_cast<void>(contacts.take(card.text(), now));
        return true;
    }

    bool ask_there(std::string_view node, std::string_view name, int turns) {
        const auto answer = question(node, {{"card", name}, {"turns", turns}});
        const auto text   = answer ? oself::text_in(*answer, "card") : std::nullopt;
        return text && learn(name, *text);
    }

    // Asked where it is; and, where it is not known or nobody there answers, those one knows whether they know it.
    bool ask(std::string_view name, int turns, std::string_view but = {}) {
        if (const auto known = contacts.find(name)) {
            const auto reach = read_reach(known->card().statement.body, system.now());
            const bool node  = known->card().keys.subject() == openself::Subject::node;
            if (ask_all(way(self, node ? name : std::string_view{}, reach ? reach->inbox : std::vector<std::string>{}, {}), name, 0, but)) return true;
        }
        if (turns <= 0) return false;
        auto whom = system.domain().nodes;
        whom.append_range(contacts.nodes(kAsked));
        auto all = way(self, {}, whom, {});
        std::erase(all, name);
        return ask_all(std::move(all), name, turns - 1, but);
    }
    // Those that are to be reached first, and of all of them the first that knows.
    bool ask_all(std::vector<std::string> whom, std::string_view name, int turns, std::string_view but) {
        std::erase(whom, but);
        std::erase_if(whom, [&](const std::string& at) { return places(at).empty(); });
        std::ranges::stable_partition(whom, [&](const std::string& at) { return !is_cold_node(at); });
        if (whom.size() > kAsked) whom.resize(kAsked);
        Tries<bool> tries;
        for (auto& at : whom)
            tries.push_back([this, at = std::move(at), name = std::string{name}, turns]() -> std::expected<bool, std::string> {
                if (ask_there(at, name, turns)) return true;
                return std::unexpected(std::string{no::unknown});
            });
        return !tries.empty() && first_of(std::move(tries), {}).has_value();
    }

    // ── letters on their way ────────────────────────────────────────

    bool put_out(const Letter& letter, std::string_view from) {
        const std::scoped_lock held{lock};
        if (out.put(letter, from, system.now()) == Post::Took::full) return false;
        due.try_emplace(std::format("{}/{}", letter.to, letter.digest()));
        ++changes;
        wakes.notify_all();
        return true;
    }

    // Whether letters to it are kept here: they are to one this system takes them for, or its own word is that such a node takes them.
    bool keeps_for(std::string_view name) {
        if (system.takes(name)) return true;
        std::set<std::string> by;
        {
            const std::scoped_lock held{lock};
            if (const auto it = takers.find(name); it != takers.end()) by = it->second;
        }
        return std::ranges::any_of(by, [&](const std::string& node) { return system.takes(node); });
    }

    // One letter: whether it is over with, for it was taken or is to be sealed again; else why not, of the last one that said something.
    bool carry(const Letter& letter, std::string_view from, std::set<std::string>& away, Ferry::Why& why) {
        const bool own = from.empty();
        if (!system.card(letter.to).empty()) {
            const auto given = system.given(letter, self);
            if (given.took && own) system.went(letter, self);
            if (!given.took && !given.card.empty() && own) system.stays(letter, given.card);
            return given.took || !given.card.empty();
        }
        const auto known = contacts.find(letter.to);
        const auto reach = known ? read_reach(known->card().statement.body, system.now()) : Result<Reach>{std::unexpected(Fault::closed)};
        const bool node  = known && known->card().keys.subject() == openself::Subject::node;
        const auto offer = [&](const std::string& at) {
            if (away.contains(at)) return false;
            const auto answer = question(at, {{"put", letter.line_at(system.now())}}, letter.bytes);
            if (!answer) {
                away.insert(at);
                if (why.why.empty() || why.why == no::away) why = {at, std::string{is_by_clock(at) ? no::clock : no::away}};
                return false;
            }
            if (is_so(*answer, "took")) {
                contacts.passed(letter.to);
                if (own) system.went(letter, at);
                return true;
            }
            if (const auto no = word_in(*answer, "no"); no != no::key) {
                why = {at, no};
                return false;
            }
            const auto card = oself::text_in(*answer, "card");
            if (!card || !learn(letter.to, *card)) return false;
            if (own) system.stays(letter, *card);
            return true;
        };
        const auto there = way(self, node ? letter.to : std::string{}, reach ? reach->inbox : std::vector<std::string>{}, {});
        if (std::ranges::any_of(there, offer)) return true;
        // Its receiver takes its letters here.
        if (reach && std::ranges::contains(reach->inbox, self) && keeps_for(letter.to) && keeps(letter, own ? self : std::string{from})) {
            if (own) system.went(letter, self);
            return true;
        }
        // One that was given to this node to go on is not given to a third of the domain.
        return own && std::ranges::any_of(way(self, {}, system.domain().nodes, {}), [&](const std::string& at) { return !std::ranges::contains(there, at) && offer(at); });
    }

    void carry_all_to(const std::string& name, const std::vector<std::string>& digests) {
        std::set<std::string> away;
        for (const auto& digest : digests) {
            std::optional<Letter> letter;
            std::string           from;
            {
                const std::scoped_lock held{lock};
                if (over) break;
                letter = out.one(name, digest, system.now());
                from   = out.from(name, digest);
            }
            Ferry::Why why;
            // One whose time is over stays until that is certain (`Bounds::settles`); one that does not read is of no use.
            const bool done = letter ? carry(*letter, from, away, why) : !out.one(name, digest, 0);
            const std::scoped_lock held{lock};
            const auto key = std::format("{}/{}", name, digest);
            if (done) {
                out.drop(name, digest);
                due.erase(key);
            } else if (const auto it = due.find(key); it != due.end()) {
                it->second.rest = std::clamp(it->second.rest * 2, bounds.again, bounds.seldom);
                it->second.next = Clock::now() + it->second.rest;
                it->second.why  = std::move(why);
                ++changes;    // whoever starts what is due has reckoned without this one
            }
        }
        const std::scoped_lock held{lock};
        carried.erase(name);
        wakes.notify_all();
    }

    // The one thread that is always there: it starts what is due and forgets what is over.
    void see_to_all() {
        {
            const std::scoped_lock held{lock};
            for (const auto& name : out.names())
                for (const auto& digest : out.digests(name)) due.try_emplace(std::format("{}/{}", name, digest));
        }
        auto minute = Clock::now();
        auto here   = system.now();    // at `minute`
        auto settled = minute + bounds.settles;
        for (;;) {
            const auto inboxes = system.inbox();
            std::vector<Letter> ended;
            {
                std::unique_lock held{lock};
                if (over) return;
                const auto now = Clock::now();
                std::map<std::string, std::vector<std::string>> goes;
                for (const auto& [key, d] : due)
                    if (d.next <= now) {
                        const auto cut = key.find('/');
                        if (!carried.contains(key.substr(0, cut))) goes[key.substr(0, cut)].push_back(key.substr(cut + 1));
                    }
                for (auto& [name, digests] : goes) {
                    if (carried.size() >= kCarriers) break;
                    carried.insert(name);
                    crew.start([this, name, digests] { carry_all_to(name, digests); });
                }
                for (const auto& at : inboxes)
                    if (at != self && waits_at.insert(at).second) crew.start([this, at] { wait_at(at); });
                if (now - minute >= bounds.looks) {
                    // The clock went on while this program did not, or was set: the computer slept, and may be somewhere else. On some
                    // systems both clocks go on then, and this comes late.
                    const auto then    = std::exchange(here, system.now());
                    const auto went    = std::chrono::duration_cast<milliseconds>(now - minute);
                    const bool is_anew = std::chrono::abs(milliseconds{here - then} - went) > kSlept || went > bounds.looks + kSlept;
                    if (is_anew) settled = now + bounds.settles;
                    if (now >= settled) {
                        static_cast<void>(kept.forget_old(here));
                        for (auto& letter : out.forget_old(here)) {
                            due.erase(std::format("{}/{}", letter.to, letter.digest()));
                            ended.push_back(std::move(letter));
                        }
                    }
                    std::erase_if(due, [&](const auto& one) { return !out.holds(one.first.substr(0, one.first.find('/')), one.first.substr(one.first.find('/') + 1)); });
                    std::erase_if(asks, [&](const auto& one) { return one.second.use_count() == 1 && now - one.second->used > kIdle; });
                    std::erase_if(passed_on, [&](const auto& one) { return now - one.second.first > kIdle; });
                    held.unlock();
                    static_cast<void>(contacts.lived(std::min<milliseconds>(went, bounds.looks + kSlept)));    // asleep it was not there
                    contacts.save();
                    if (is_anew) wakes_up();
                    minute = now;
                    held.lock();
                }
                auto next = minute + bounds.looks;
                for (const auto& [key, d] : due)
                    if (!carried.contains(key.substr(0, key.find('/'))) && d.next > now) next = std::min(next, d.next);
                const auto from = changes;
                if (ended.empty()) wakes.wait_until(held, next, [&] { return over || changes != from || (carried.size() < kCarriers && std::ranges::any_of(due, [&](const auto& one) {
                    return one.second.next <= Clock::now() && !carried.contains(one.first.substr(0, one.first.find('/')));
                })); });
            }
            for (const auto& letter : ended) system.stays(letter, {});
        }
    }

    // ── where this node takes its letters ───────────────────────────

    void wait_at(const std::string& node) {
        for (milliseconds rest = std::chrono::seconds{1}; !is_over() && std::ranges::contains(system.inbox(), node);) {
            if (auto way = opened(direct(node), openferry::For::wait, Json::object())) {
                rest = std::chrono::seconds{1};
                {
                    const std::scoped_lock held{lock};
                    waiting.insert(node);
                }
                const std::shared_ptr<Stream> path{std::move(*way)};
                {
                    const std::scoped_lock held{lock};
                    holds.insert_or_assign(node, path);
                }
                Lines lines{shared(path)};
                fetch_from(node);
                hears_of(lines, node);
                const std::scoped_lock held{lock};
                waiting.erase(node);
                holds.erase(node);
                fetched.erase(node);
            }
            if (!rests(rest)) break;
            rest = std::min<milliseconds>(rest * 2, std::chrono::minutes{5});
        }
        const std::scoped_lock held{lock};
        waits_at.erase(node);
    }

    // Until it was silent for too long. Whoever is at either end says at least every minute that it is there.
    void hears_of(Lines& lines, const std::string& node) {
        for (auto last = Clock::now(); !is_over();) {
            const auto line = lines.line(openferry::alive / 2);
            if (!line) {
                if (lines.why() != Lines::Why::late || Clock::now() - last > openferry::gone || !lines.write("\n")) return;
                continue;
            }
            last = Clock::now();
            const auto is = oself::read_object(*line);
            if (!is.is_object()) continue;
            if (is.contains("letter")) fetch_from(node);
            else if (const auto id = oself::text_in(is, "relayed")) crew.start([this, node, id = *id] { is_reached_by(node, id); });
        }
    }

    // Somebody who does not reach this node reaches it through that one.
    void is_reached_by(const std::string& relay, const std::string& id) {
        auto way = opened(direct(relay), openferry::For::relayed, {{"id", id}});
        if (!way) return;
        const Came how{By::relayed, relay};
        if (auto path = answered(std::move(*way), how, bounds.opens)) serve(std::move(path), how);
    }

    // Paths that were open lead nowhere, and nobody of one's own is known to be where they were.
    void wakes_up() {
        std::vector<std::shared_ptr<Stream>> all;
        {
            const std::scoped_lock held{lock};
            for (auto& one : holds | std::views::values) all.push_back(one.lock());
            asks.clear();
            near.clear();
            sought_direct.clear();
            for (auto& one : due | std::views::values) one = {};
            ++changes;
        }
        for (auto& one : all)
            if (one) one->end();
        system.seeks();
    }

    // For each of this system, what is kept there: by that the node learns for whom it is to keep letters as well.
    void fetch_from(const std::string& node, bool only_new = false) {
        const auto now = system.now();
        for (const auto& subject : system.subjects()) {
            {
                const std::scoped_lock held{lock};
                if (!fetched[node].insert(subject).second && only_new) continue;
            }
            const auto says = system.sign(subject, {.kind = std::string{openferry::kind::takes}, .from = subject, .to = {node}, .when = now,
                                                    .until = now + std::chrono::milliseconds{std::chrono::hours{1}}.count(), .body = {{"node", self}}});
            if (!says) continue;
            const Json asked {{"take", subject}, {"by", system.card(subject) + says->text()}};
            for (std::size_t came = kAtATime; came == kAtATime && !is_over();) {
                came = over_letters<std::size_t>(node, [&](Lines& lines, milliseconds most) -> std::optional<std::size_t> {
                    const auto answer = lines.say(asked) ? lines.object(most) : std::nullopt;
                    if (!answer) return std::nullopt;
                    const auto n = oself::number_in(*answer, "letters");
                    if (!n || std::cmp_greater(*n, kAtATime)) return 0;
                    Json done = Json::array();
                    for (std::int64_t i = 0; i < *n; ++i) {
                        const auto line   = lines.line(bounds.answers);
                        auto       letter = line ? read_letter(*line, now) : Result<Letter>{std::unexpected(Fault::malformed)};
                        auto       bytes  = letter ? lines.bytes(letter->size, bounds.answers) : std::nullopt;
                        if (!bytes) return std::nullopt;
                        letter->bytes = std::move(*bytes);
                        const auto given = letter->to == subject ? system.given(*letter, node) : Given{.took = true, .card = {}};
                        if (given.took || !given.card.empty()) done.push_back(letter->digest());    // one that nobody can open is of use to nobody
                    }
                    if (done.empty()) return 0;
                    if (!lines.say({{"drop", done}}) || !lines.object(bounds.answers)) return std::nullopt;
                    return done.size() == static_cast<std::size_t>(*n) ? static_cast<std::size_t>(*n) : 0;
                }).value_or(0);
            }
        }
    }

    // ── what others ask this node ───────────────────────────────────

    void came(Way raw) {
        was_at(*raw);
        comes_in(std::move(raw), {});
    }
    // A stream another opened: a path begins on it, or one there is goes on over it.
    void comes_in(Way raw, Came how) {
        const auto there = how.by == By::datagrams ? quic->quality(how.on) : std::nullopt;
        const auto from  = there ? there->there.address.to_string() : std::string{};
        {
            const std::scoped_lock held{lock};
            std::size_t all = 0;
            for (const auto n : paths | std::views::values) all += n;
            if (over || all >= bounds.paths) return;
            // Somebody who opens streams without end, and proves nothing on them, leaves room for others.
            if (!from.empty()) {
                auto& n = nobody_yet[from];
                if (n >= std::max<std::size_t>(1, bounds.paths / 16)) return;
                ++n;
            }
            ++paths[""];    // nobody yet
        }
        crew.start([this, raw = std::make_shared<Way>(seen(std::move(raw))), how = std::move(how), from] {
            Lines      lines{std::move(*raw)};
            const auto until = Clock::now() + bounds.opens;
            const bool goes  = lines.begins(kOn, bounds.opens);
            auto       path  = goes ? nullptr : answered(lines.rest(), how, std::max(milliseconds{0}, std::chrono::ceil<milliseconds>(until - Clock::now())));
            if (!goes) proved_or_gone(from);
            if (goes) goes_on(lines, how), proved_or_gone(from);
            else if (path) serve(std::move(path), how);
            leaves("");
        });
    }
    void proved_or_gone(const std::string& from) {
        if (from.empty()) return;
        const std::scoped_lock held{lock};
        if (const auto it = nobody_yet.find(from); it != nobody_yet.end() && --it->second == 0) nobody_yet.erase(it);
    }
    void leaves(std::string_view peer) {
        const std::scoped_lock held{lock};
        const auto it = paths.find(peer);
        if (it != paths.end() && --it->second == 0) paths.erase(it);
    }

    void serve(std::unique_ptr<Path> path, const Came& how) {
        const auto peer = path->name();
        met(path->peer());
        Lines lines{std::move(path)};
        {
            const std::scoped_lock held{lock};
            if (over) return;
            if (auto& n = paths[peer]; ++n > std::max<std::size_t>(1, bounds.paths / 4)) {
                --n;
                static_cast<void>(lines.say(refuses(no::full)));
                return;
            }
        }
        if (const auto first = lines.object(bounds.answers)) serves(lines, peer, *first, how);
        leaves(peer);
    }

    void serves(Lines& lines, const std::string& peer, const Json& first, const Came& how) {
        const auto what = openferry::path_for(oself::text_in(first, "for").value_or(""));
        if (!what) return static_cast<void>(lines.say(refuses(no::unknown)));
        switch (*what) {
            case openferry::For::letters: return letters(lines, peer);
            case openferry::For::wait: return waits(lines, peer);
            case openferry::For::relay: return relays(lines, peer, oself::text_in(first, "to").value_or(""));
            case openferry::For::relayed: return meets(lines, peer, oself::text_in(first, "id").value_or(""));
            case openferry::For::content: return contents(lines, peer);
            case openferry::For::direct: return directs(lines, peer, first, how.relay);
            case openferry::For::pair:
                if (const auto with = pairs_now(); !with) static_cast<void>(lines.say(refuses(no::unknown)));
                else return with->answers(lines, peer, first);
                return;
            case openferry::For::bus:
                if (const auto takes = system.bus(peer); !takes) static_cast<void>(lines.say(refuses(no::unknown)));
                else if (lines.say(yes())) takes(lines.rest());
        }
    }

    std::shared_ptr<Pairing> pairs_now() const {
        const std::scoped_lock held{lock};
        return pairing && !pairing->over() ? pairing : nullptr;
    }

    void letters(Lines& lines, const std::string& peer) {
        std::string taken;    // whose letters the last answer was about
        for (bool goes = lines.say(yes()); goes;) {
            const auto asked = lines.object(openferry::gone);
            if (!asked) return;
            if (const auto put = asked->find("put"); put != asked->end()) {
                const auto size = put->is_object() ? oself::number_in(*put, "size") : std::nullopt;
                // What cannot be read past ends the path.
                if (!size || std::cmp_greater(*size, openferry::largest)) return static_cast<void>(lines.say(refuses(no::size)));
                auto bytes = lines.bytes(static_cast<std::size_t>(*size), bounds.answers);
                if (!bytes) return;
                auto letter = read_letter(put->dump(), system.now());
                if (letter) letter->bytes = std::move(*bytes);
                goes = lines.say(letter ? takes(*letter, peer) : refuses(letter.error() == Fault::ended ? no::ended : no::size));
            } else if (const auto name = oself::text_in(*asked, "take")) {
                taken = *name;
                goes  = gives(lines, peer, *name, oself::text_in(*asked, "by").value_or(""));
            } else if (const auto gone = asked->find("drop"); gone != asked->end() && gone->is_array()) {
                {
                    const std::scoped_lock held{lock};
                    const auto it = takers.find(taken);
                    if (it != takers.end() && it->second.contains(peer))
                        for (const auto& digest : *gone)
                            if (digest.is_string()) kept.drop(taken, digest.get<std::string>());
                }
                goes = lines.say(yes());
            } else if (const auto of = oself::text_in(*asked, "card")) {
                goes = lines.say(knows(peer, *of, static_cast<int>(std::min<std::int64_t>(oself::number_in(*asked, "turns").value_or(0), openferry::turns))));
            } else {
                goes = lines.say(refuses(no::unknown));
            }
        }
    }

    // A letter that somebody brings: to one of this system, to one it keeps letters for, or of its domain and to go on.
    Json takes(const Letter& letter, const std::string& from) {
        if (!system.card(letter.to).empty()) {
            const auto given = system.given(letter, from);
            if (given.took) return {{"took", true}};
            if (given.card.empty()) return refuses(no::full);
            auto answer    = refuses(no::key);
            answer["card"] = with_nodes(given.card);
            return answer;
        }
        const auto known = contacts.find(letter.to);
        const auto reach = known ? read_reach(known->card().statement.body, system.now()) : Result<Reach>{std::unexpected(Fault::closed)};
        if (keeps_for(letter.to) && (!reach || std::ranges::contains(reach->inbox, self))) return keeps(letter, from) ? Json{{"took", true}} : refuses(no::full);
        if (std::ranges::contains(system.domain().nodes, from)) return put_out(letter, from) ? Json{{"took", true}} : refuses(no::full);
        return refuses(no::nobody);
    }

    // Until its receiver fetches it, whose node is told where it waits here. False: there is no room.
    bool keeps(const Letter& letter, const std::string& from) {
        std::vector<std::shared_ptr<Lines>> told;
        // Those that took letters for it here, and those its card names: one may have asked before its receiver was known here.
        const auto known = contacts.find(letter.to);
        const auto reach = known ? read_reach(known->card().statement.body, system.now()) : Result<Reach>{std::unexpected(Fault::closed)};
        std::set<std::string> nodes;
        if (reach) nodes.insert_range(reach->inbox);
        {
            const std::scoped_lock held{lock};
            if (kept.put(letter, from, system.now()) == Post::Took::full) return false;
            if (const auto it = takers.find(letter.to); it != takers.end()) nodes.insert_range(it->second);
            for (const auto& node : nodes)
                if (const auto w = waiters.find(node); w != waiters.end()) told.push_back(w->second);
        }
        for (const auto& one : told) static_cast<void>(one->say({{"letter", letter.to}}));
        return true;
    }

    // The letters that are kept for a name, to the node it says takes them.
    bool gives(Lines& lines, const std::string& peer, const std::string& name, const std::string& by) {
        const auto now  = system.now();
        const auto read = read_text(by);
        const bool may  = (system.takes(name) || system.takes(peer)) && read && !read->cards.empty() && read->rest.size() == 1 && learn(name, by, peer);
        const auto known = may ? contacts.find(name) : std::nullopt;
        const auto says  = known ? known->check(read->rest.front().text(), now) : oself::Result<oself::Statement>{std::unexpected(openself::Fault::author)};
        if (!says || says->kind != openferry::kind::takes || !std::ranges::contains(says->to, self) || oself::text_in(says->body, "node") != peer) return lines.say(refuses(no::nobody));
        contacts.passed(name, false);
        std::vector<Letter> all;
        {
            const std::scoped_lock held{lock};
            takers[name].insert(peer);
            all = kept.to(name, kAtATime, now);
            // What is on its way to it from here and found nobody is tried again: it says where it is.
            for (auto& [key, one] : due)
                if (key.starts_with(name)) one = {}, ++changes;
        }
        wakes.notify_all();
        if (!lines.say({{"letters", all.size()}})) return false;
        return std::ranges::all_of(all, [&](const Letter& letter) { return lines.say(letter.line_at(now)) && lines.write(letter.bytes); });
    }

    // Of one name only, and never whom else it knows. One that does not want to be introduced is as one that is not known.
    Json knows(const std::string& peer, const std::string& name, int turns) {
        if (auto own = system.card(name); !own.empty()) return {{"card", with_nodes(std::move(own))}};
        const auto told = [&]() -> std::optional<Json> {
            const auto known = contacts.find(name);
            if (!known || (!known->card().introduce && !keeps_for(name))) return std::nullopt;
            return Json{{"card", with_nodes(known->card().statement.text())}};
        };
        if (auto is = told()) return std::move(*is);
        if (turns > 0 && !contacts.find(name)) {
            {
                const std::scoped_lock held{lock};
                auto& [since, n] = passed_on[peer];
                if (Clock::now() - since > kIdle) since = Clock::now(), n = 0;
                if (++n > kPassedOn) return refuses(no::unknown);
            }
            if (ask(name, turns, peer))
                if (auto is = told()) return std::move(*is);
        }
        return refuses(no::unknown);
    }

    void waits(Lines& lines, const std::string& peer) {
        auto own = std::make_shared<Lines>(lines.rest());
        {
            const std::scoped_lock held{lock};
            waiters.insert_or_assign(peer, own);
        }
        if (own->say(yes()))
            for (auto last = Clock::now(); !is_over();) {
                const auto line = own->line(openferry::alive / 2);
                if (line) last = Clock::now();
                else if (own->why() != Lines::Why::late || Clock::now() - last > openferry::gone || !own->write("\n")) break;
            }
        const std::scoped_lock held{lock};
        if (const auto it = waiters.find(peer); it != waiters.end() && it->second == own) waiters.erase(it);
    }

    // A stream of its own from a node that waits here, which is told to open one; nothing: it does not, or waits here no more.
    Way comes(const std::string& to) {
        const auto             id   = some_id();
        const auto             here = std::make_shared<Meeting>();
        std::shared_ptr<Lines> told;
        here->node = to;
        {
            const std::scoped_lock held{lock};
            const auto             it = waiters.find(to);
            if (it == waiters.end() || over) return nullptr;
            told = it->second;
            meetings.emplace(id, here);
        }
        static_cast<void>(told->say({{"relayed", id}}));
        Way other;
        {
            std::unique_lock held{here->lock};
            here->met.wait_for(held, bounds.opens, [&] { return here->other || here->over; });
            here->over = true;
            other      = std::move(here->other);
        }
        const std::scoped_lock held{lock};
        meetings.erase(id);
        return other;
    }

    // The two streams are joined from the next byte on: what the two say then is for one another.
    void relays(Lines& lines, const std::string& peer, const std::string& to) {
        const auto other = system.relays(peer, to) ? comes(to) : nullptr;
        if (!other) return static_cast<void>(lines.say(refuses(no::away)));
        if (!lines.say(yes())) return;
        const auto one = lines.rest();
        join(*one, *other);
    }
    void meets(Lines& lines, const std::string& peer, const std::string& id) {
        std::shared_ptr<Meeting> there;
        {
            const std::scoped_lock held{lock};
            if (const auto it = meetings.find(id); it != meetings.end() && it->second->node == peer) there = it->second;
        }
        if (!there) return static_cast<void>(lines.say(refuses(no::unknown)));
        const std::scoped_lock held{there->lock};
        if (there->over || there->other || !lines.say(yes())) return;
        there->other = lines.rest();
        there->met.notify_all();
    }

    void contents(Lines& lines, const std::string& peer) {
        for (bool goes = lines.say(yes()); goes;) {
            const auto asked  = lines.object(openferry::gone);
            const auto digest = asked ? oself::text_in(*asked, "get") : std::nullopt;
            if (!digest) return;
            auto is = system.content(peer, *digest);
            if (!is) {
                goes = lines.say(refuses(no::unknown));
                continue;
            }
            goes = lines.say({{"size", is->size}});
            for (auto left = is->size; goes && left > 0;) {
                auto piece = is->next();
                if (piece.empty()) return;    // there was less than it said: the path ends in the middle, and whoever gets it knows
                piece.resize(std::min<std::uint64_t>(piece.size(), left));
                left -= piece.size();
                goes = lines.write(piece);
            }
        }
    }
};

Ferry::Ferry(std::filesystem::path root, System& system, std::vector<std::unique_ptr<Maker>> makers, Bounds bounds)
    : impl_(std::make_unique<Impl>(std::move(root), system, std::move(makers), bounds)) {}
Ferry::~Ferry() = default;

void Ferry::came(Way raw) { impl_->came(std::move(raw)); }
void Ferry::datagrams(std::unique_ptr<Udp> at, bool answers) { impl_->datagrams(std::move(at), answers); }
bool Ferry::send(const Letter& letter) { return impl_->put_out(letter, {}); }
Contacts& Ferry::contacts() { return impl_->contacts; }

void Ferry::heard(std::string at) {
    auto& of = *impl_;
    of.crew.start([&of, at = std::move(at)] {
        // One that is known to be there says it once a minute, and is not asked who it is each time.
        {
            const std::scoped_lock held{of.lock};
            if (std::ranges::contains(of.near | std::views::values, at) && !of.cold.contains(at)) return;
        }
        const auto maker = std::ranges::find(of.makers, std::string_view{"tcp"}, [](const auto& m) { return m->by(); });
        auto       way   = maker == of.makers.end() ? std::unexpected(std::string{}) : (*maker)->reach(at, of.bounds.opens, of.ends.get_token());
        if (!way) return;
        auto nodes = of.system.domain().nodes;
        nodes.append_range(of.system.expects());
        const auto path  = open_path(of.seen(std::move(*way)), of.proof, [&](const oself::Card& is) { return std::ranges::contains(nodes, is.name()); }, of.system.now(), of.bounds.opens);
        if (!path) return static_cast<void>(of.has_another_clock(path.error()));
        // Where it is comes first: whoever finds that it is known can reach it.
        {
            const std::scoped_lock held{of.lock};
            of.cold.erase(at);
            of.near.insert_or_assign((*path)->name(), at);
            ++of.changes;
            for (auto& one : of.due | std::views::values) one = {};
        }
        of.met((*path)->peer());
        of.contacts.found((*path)->name(), at);
        of.wakes.notify_all();
        of.system.found((*path)->name());
    });
}

void Ferry::pairs(std::shared_ptr<Pairing> pairing) {
    const auto before = [&] {
        const std::scoped_lock held{impl_->lock};
        return std::exchange(impl_->pairing, std::move(pairing));
    }();
    if (before) before->end();
}

void Ferry::meets(std::string at, bool gave) {
    auto&      of   = *impl_;
    const auto with = of.pairs_now();
    if (!with) return;
    if (const std::scoped_lock held{of.lock}; std::exchange(of.meeting[at], with) == with) return;    // one for the pairing before is about to end
    const auto done = [&of, at, with] {
        const std::scoped_lock held{of.lock};
        if (const auto it = of.meeting.find(at); it != of.meeting.end() && it->second == with) of.meeting.erase(it);
    };
    // Once; and whether it may be done again.
    const auto goes_there = [&of, at, with] {
        const auto maker = std::ranges::find(of.makers, std::string_view{"tcp"}, [](const auto& m) { return m->by(); });
        auto       way   = maker == of.makers.end() ? std::unexpected(std::string{}) : (*maker)->reach(at, of.bounds.opens, of.ends.get_token());
        if (!way) return true;
        // Whoever it is, unless a line says who.
        const auto wanted = [&](const oself::Card& is) { return is.name() != of.self && (!with->reads() || with->reads()->node == is.name()); };
        auto       path   = open_path(of.seen(std::move(*way)), of.proof, wanted, of.system.now(), of.bounds.opens);
        if (!path) return static_cast<void>(of.has_another_clock(path.error())), true;
        const auto is   = (*path)->peer();
        const auto peer = is.name();
        {
            const std::scoped_lock held{of.lock};
            of.near.insert_or_assign(peer, at);    // what follows from an agreement goes there
        }
        Lines      lines{std::move(*path)};
        const bool again = with->opens(lines, peer);
        const auto all   = with->others();
        if (std::ranges::any_of(all, [&](const Pairing::Other& one) { return one.node == peer && one.here && one.there; })) {
            of.met(is);
            of.contacts.found(peer, at);
        } else {
            const std::scoped_lock held{of.lock};
            if (const auto it = of.near.find(peer); it != of.near.end() && it->second == at) of.near.erase(it);
        }
        return again;
    };
    const bool goes = of.crew.start([&of, with, gave, done, goes_there] {
        const auto waits = [&] {
            for (const auto until = Clock::now() + kMeetsAgain; Clock::now() < until; std::this_thread::sleep_for(milliseconds{50}))
                if (of.ends.stop_requested() || with->over()) return false;
            return true;
        };
        while (goes_there() && gave && waits()) {}
        done();
    });
    if (!goes) done();
}

bool Ferry::lacks() const {
    const auto& of = *impl_;
    for (const auto& node : of.system.domain().nodes) {
        if (node == of.self) continue;
        {
            const std::scoped_lock held{of.lock};
            if (of.near.contains(node) || of.waiters.contains(node) || of.waiting.contains(node)) continue;
        }
        const auto known = of.contacts.find(node);
        const auto reach = known ? read_reach(known->card().statement.body, of.system.now()) : Result<Reach>{std::unexpected(Fault::closed)};
        if (!reach || (reach->at.empty() && std::ranges::all_of(reach->inbox, [&](const std::string& one) { return one == node; }))) return true;
    }
    return false;
}
std::vector<std::string> Ferry::nearby() const {
    const auto               nodes = impl_->system.domain().nodes;
    const std::scoped_lock   held{impl_->lock};
    std::vector<std::string> out = impl_->near | std::views::keys | std::ranges::to<std::vector>();
    for (const auto& node : nodes)
        if (node != impl_->self && !impl_->near.contains(node) && !impl_->contacts.where(node).empty()) out.push_back(node);
    return out;
}

std::optional<oself::Known> Ferry::ask(std::string_view name) {
    static_cast<void>(impl_->ask(name, openferry::turns));
    return impl_->contacts.find(name);
}

std::expected<Way, std::string> Ferry::open(std::string_view node, openferry::For what, Json more) {
    // What it answers where it was reached holds by any other way as well.
    return impl_->opened(impl_->used(impl_->any_way(std::string{node})), what, std::move(more));
}

std::expected<void, std::string> Ferry::fetch(std::string_view node, std::string_view digest, std::uint64_t most, const std::function<bool(std::string_view)>& into) {
    auto way = open(node, openferry::For::content);
    if (!way) return std::unexpected(std::move(way.error()));
    Lines      lines{std::move(*way)};
    const auto answer = lines.say({{"get", digest}}) ? lines.object(impl_->bounds.answers) : std::nullopt;
    const auto size   = answer ? oself::number_in(*answer, "size") : std::nullopt;
    if (!size) return std::unexpected("it is not there, or not for this node");
    if (std::cmp_greater(*size, most)) return std::unexpected("it is larger than was said");
    crypto_hash_sha256_state state;
    crypto_hash_sha256_init(&state);
    for (auto left = static_cast<std::uint64_t>(*size); left > 0;) {
        const auto piece = lines.bytes(std::min<std::uint64_t>(left, std::uint64_t{1} << 18), impl_->bounds.answers);
        if (!piece) return std::unexpected("it ended on its way");
        crypto_hash_sha256_update(&state, reinterpret_cast<const unsigned char*>(piece->data()), piece->size());
        if (!into(*piece)) return std::unexpected("it cannot be kept here");
        left -= piece->size();
    }
    Bytes32 is {};
    crypto_hash_sha256_final(&state, is.data());
    if (oself::hex(is) != digest) return std::unexpected("it is something else than what was asked for");
    return {};
}

std::string Ferry::cards_of(std::string_view name) {
    auto own = impl_->system.card(name);
    if (own.empty())
        if (const auto known = impl_->contacts.find(name)) own = known->card().statement.text();
    return impl_->with_nodes(std::move(own));
}

void Ferry::changed() {
    std::vector<std::string> waits;
    {
        const std::scoped_lock held{impl_->lock};
        ++impl_->changes;
        for (auto& one : impl_->due | std::views::values) one = {};
        impl_->sought_direct.clear();
        waits.assign_range(impl_->waiting);
    }
    impl_->wakes.notify_all();
    for (auto& node : waits) impl_->crew.start([of = impl_.get(), node = std::move(node)] { of->fetch_from(node, true); });
}

Ferry::Stands Ferry::stands() const {
    Stands out;
    out.contacts = impl_->contacts.size();
    const auto best = [&](const std::string& node, Reached is) {
        const auto [it, first] = out.reaches.try_emplace(node, is);
        if (!first && is.by < it->second.by) it->second = std::move(is);
    };
    std::vector<std::pair<std::string, Quic::Conn>> by_datagrams;
    {
        const std::scoped_lock held{impl_->lock};
        by_datagrams.assign(impl_->datagrams_to.begin(), impl_->datagrams_to.end());
        for (const auto& one : impl_->standing)
            if (!one.course.expired()) best(one.node, {one.how.by, one.how.by == By::relayed ? one.how.relay : std::string{}, one.round});
    }
    // A connection there is counts also where no path is open; and it knows the round better.
    for (const auto& [node, on] : by_datagrams)
        if (const auto is = impl_->quic->quality(on)) {
            const auto it = out.reaches.find(node);
            if (it == out.reaches.end() || it->second.by != By::direct) out.reaches.insert_or_assign(node, Reached{By::datagrams, {}, is->round});
        }
    const std::scoped_lock held{impl_->lock};
    out.waiting = impl_->out.size();
    out.kept    = impl_->kept.size();
    for (const auto n : impl_->paths | std::views::values) out.paths += n;
    out.inboxes.assign(impl_->waiting.begin(), impl_->waiting.end());
    for (const auto& [key, one] : impl_->due)
        if (one.rest.count() != 0) out.why.insert_or_assign(key.substr(0, key.find('/')), one.why);
    for (const auto& [node, is] : impl_->clocks)
        if (Clock::now() - is.second < kClocks) out.clocks.emplace(node, is.first);
    return out;
}

}  // namespace luban::oferry

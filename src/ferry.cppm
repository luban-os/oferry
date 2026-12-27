// luban.oferry.ferry: a node of openferry: what others ask it over a path, letters that go their way until somebody took
// them, and those that wait at its inboxes for it. It reads the bytes of strangers, so it holds no key and opens no letter:
// what it needs of the system it is in is one interface, `System`.
export module luban.oferry.ferry;

import std;
export import luban.oferry.contacts;
export import luban.oferry.letters;
export import luban.oferry.tcp;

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
    // For a node that asks: what goes with a statement, and the bus of this system. Nothing: it is not for that one.
    virtual std::optional<Content>          content(std::string_view, std::string_view) { return std::nullopt; }
    virtual std::function<void(Way)>        bus(std::string_view) { return {}; }
};

struct Bounds {
    std::size_t   contacts { openferry::contacts }, given { 100 };    // of the second: cards nobody asked for
    std::size_t   letters { openferry::letters };
    std::uint64_t room { openferry::room };
    std::size_t   paths { 256 };                                       // that others opened, at a time; a quarter of them by one
    milliseconds  opens { std::chrono::seconds{10} }, answers { std::chrono::seconds{30} };
    milliseconds  again { std::chrono::minutes{1} }, seldom { std::chrono::hours{1} };    // a letter nobody took: doubling to
};

class Ferry {
public:
    Ferry(std::filesystem::path root, System& system, std::vector<std::unique_ptr<Maker>> makers, Bounds bounds = {});
    ~Ferry();

    // Somebody opened it: who they are and what for is seen to on a thread of its own.
    void                                    came(Way raw);
    // Where one of the domain says that it listens (`Link`).
    void                                    heard(std::string at);

    // The newest card of somebody, asked for where they can be; nothing: they are not known, and nobody asked knew them.
    std::optional<oself::Known>             ask(std::string_view name);
    // A letter goes its way until somebody took it or its time is over. False: there is no room for it.
    bool                                    send(const Letter& letter);
    // A path to a node for one thing, direct or through one that both reach. Else why there is none, in a line.
    std::expected<Way, std::string>         open(std::string_view node, openferry::For what, Json more = Json::object());
    // What goes with a statement, by its digest, which is checked: `into` gets it piece by piece.
    std::expected<void, std::string>        fetch(std::string_view node, std::string_view digest, std::uint64_t most, const std::function<bool(std::string_view)>& into);
    // The cards of somebody and of the nodes of their inbox, as they are given to others.
    std::string                             cards_of(std::string_view name);

    // Cards, inboxes, or where this node is have changed: what waits is tried at once.
    void                                    changed();
    Contacts&                               contacts();
    struct Stands {
        std::size_t waiting { 0 }, kept { 0 }, paths { 0 }, contacts { 0 };    // letters that wait to go; that wait for others
        std::vector<std::string> inboxes;                                         // where this node waits now
    };
    Stands                                  stands() const;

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
namespace no = openferry::no;

constexpr std::size_t kAtATime = 64;      // letters in one answer
constexpr std::size_t kAsked = 8;         // nodes a question is passed on to
constexpr int         kPassedOn = 30;     // questions a minute one node has passed on
constexpr std::size_t kCarriers = 16;
constexpr auto        kIdle = std::chrono::seconds{60};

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

private:
    Way                      of_;
    std::shared_ptr<Streams> by_;
};

// Threads that end by themselves; whoever ends the crew has ended what they wait for.
class Crew {
public:
    ~Crew() { join(); }
    void start(std::function<void()> does) {
        const std::scoped_lock held{lock_};
        std::erase_if(all_, [](const One& one) { return one.over->load(); });
        if (closed_) return;
        auto over = std::make_shared<std::atomic<bool>>(false);
        all_.push_back({over, std::jthread{[over, does = std::move(does)] {
            does();
            over->store(true);
        }}});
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
};

Json yes() { return {{"ok", true}}; }
Json refuses(std::string_view why) { return {{"no", why}}; }
bool is_yes(const std::optional<Json>& answer) { return answer && answer->value("ok", false); }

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
    std::map<std::string, std::size_t, std::less<>>               paths;       // that others opened, by whom
    std::map<std::string, std::pair<Clock::time_point, int>, std::less<>> passed_on;
    std::set<std::string>                waits_at, waiting;                    // inboxes: seen to; where the wait stands
    std::uint64_t                        changes { 0 };

    Crew                                 crew;
    std::jthread                         carries;

    Impl(std::filesystem::path root, System& system, std::vector<std::unique_ptr<Maker>> makers, Bounds bounds)
        : system(system), bounds(bounds), makers(std::move(makers)), self(system.node()),
          proof(self, [&system, name = self] { return system.card(name); }, [&system, name = self](oself::Statement s) { return system.sign(name, std::move(s)); }),
          contacts(root / "contacts", bounds.contacts, bounds.given), kept(root / "kept", bounds.letters, bounds.room), out(root / "out", bounds.letters, bounds.room) {
        carries = std::jthread{[this] { see_to_all(); }};
    }
    ~Impl() {
        {
            const std::scoped_lock held{lock};
            over = true;
            for (auto& m : meetings | std::views::values) {
                const std::scoped_lock its{m->lock};
                m->over = true;
                m->met.notify_all();
            }
        }
        wakes.notify_all();
        streams->end();
        crew.join();
        carries.join();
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

    std::expected<std::unique_ptr<Path>, std::string> direct(std::string_view node) {
        std::vector<At> to;
        {
            const std::scoped_lock held{lock};
            if (const auto it = near.find(node); it != near.end()) to.push_back({"tcp", it->second});
        }
        if (const auto known = contacts.find(node))
            if (const auto reach = read_reach(known->card().statement.body, system.now())) to.append_range(reach->at);
        std::string why = "it does not say where it is";
        for (const auto& at : to) {
            const auto maker = std::ranges::find(makers, at.by, [](const auto& m) { return m->by(); });
            if (maker == makers.end()) continue;
            auto way = (*maker)->reach(at.to, bounds.opens);
            if (!way) {
                why = std::move(way.error());
                continue;
            }
            auto path = open_path(seen(std::move(*way)), proof, [&](const oself::Card& is) { return is.name() == node; }, system.now(), bounds.opens);
            if (path) {
                met((*path)->peer());
                return path;
            }
            why = std::move(path.error());
        }
        return std::unexpected(std::move(why));
    }

    // Through one that both reach: where it takes its letters, or one of this node's own.
    std::expected<std::unique_ptr<Path>, std::string> relayed(std::string_view node) {
        std::vector<std::string> by;
        if (const auto known = contacts.find(node))
            if (const auto reach = read_reach(known->card().statement.body, system.now())) by = reach->inbox;
        by.append_range(system.inbox());
        by.append_range(system.domain().nodes);
        std::string why = "nobody that both reach is known";
        const auto  over_it = [&](Way way) -> std::unique_ptr<Path> {
            auto path = open_path(std::move(way), proof, [&](const oself::Card& is) { return is.name() == node; }, system.now(), bounds.opens);
            if (path) return met((*path)->peer()), std::move(*path);
            why = std::move(path.error());
            return nullptr;
        };
        // It takes its letters here: it is told to come for this as well.
        if (auto way = comes(std::string{node}))
            if (auto path = over_it(std::move(way))) return path;
        for (const auto& relay : way(self, {}, by, {})) {
            if (relay == node) continue;
            auto to = opened(direct(relay), openferry::For::relay, {{"to", node}});
            if (!to) {
                why = std::move(to.error());
                continue;
            }
            if (auto path = over_it(std::move(*to))) return path;
        }
        return std::unexpected(std::move(why));
    }

    std::expected<Way, std::string> opened(std::expected<std::unique_ptr<Path>, std::string> path, openferry::For what, Json more) {
        if (!path) return std::unexpected(std::move(path.error()));
        Lines lines{std::move(*path)};
        Json  first {{"for", openferry::name_of(what)}};
        first.update(more);
        const auto answer = lines.say(first) ? lines.object(bounds.answers) : std::nullopt;
        if (!is_yes(answer)) return std::unexpected(answer ? answer->value("no", std::string{"it refuses"}) : std::string{"it did not answer"});
        return lines.rest();
    }

    void met(const oself::Card& peer) {
        static_cast<void>(contacts.take(peer.statement.text(), system.now()));
        contacts.passed(peer.name());
        if (std::ranges::contains(system.domain().nodes, peer.name())) contacts.keep(peer.name(), true);
    }

    // ── what this node asks another ─────────────────────────────────

    std::shared_ptr<Asks> asks_to(std::string_view node, bool anew) {
        {
            const std::scoped_lock held{lock};
            if (anew) asks.erase(std::string{node});
            else if (const auto it = asks.find(node); it != asks.end()) return it->second;
        }
        auto way = opened(direct(node), openferry::For::letters, Json::object());
        if (!way) return nullptr;
        auto one = std::make_shared<Asks>(std::move(*way));
        const std::scoped_lock held{lock};
        return asks.insert_or_assign(std::string{node}, one).first->second;
    }

    // `does` has the path for itself; it gives nothing where the path had ended, and is done again over a new one then.
    template <class T>
    std::optional<T> over_letters(std::string_view node, const std::function<std::optional<T>(Lines&)>& does) {
        for (const bool anew : {false, true}) {
            const auto one = asks_to(node, anew);
            if (!one) return std::nullopt;
            const std::scoped_lock held{one->lock};
            one->used = Clock::now();
            if (auto done = does(one->lines)) return done;
            if (is_over()) return std::nullopt;
        }
        return std::nullopt;
    }
    std::optional<Json> question(std::string_view node, const Json& asked, std::string_view after = {}) {
        return over_letters<Json>(node, [&](Lines& lines) -> std::optional<Json> {
            if (!lines.say(asked) || (!after.empty() && !lines.write(after))) return std::nullopt;
            return lines.object(bounds.answers);
        });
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
    bool learn(std::string_view name, std::string_view text) {
        const auto read = read_text(text);
        if (!read || read->cards.empty() || read->cards.front().from != name) return false;
        const auto now = system.now();
        const auto took = contacts.take(read->cards.front().text(), now);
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
            for (const auto& at : way(self, node ? name : std::string_view{}, reach ? reach->inbox : std::vector<std::string>{}, {}))
                if (at != but && ask_there(at, name, 0)) return true;
        }
        if (turns <= 0) return false;
        auto whom = system.domain().nodes;
        whom.append_range(contacts.nodes(kAsked));
        std::size_t asked = 0;
        for (const auto& at : way(self, {}, whom, {})) {
            if (at == but || at == name) continue;
            if (asked++ == kAsked || is_over()) break;
            if (ask_there(at, name, turns - 1)) return true;
        }
        return false;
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

    // One letter: whether it is over with, for it was taken or is to be sealed again.
    bool carry(const Letter& letter, std::string_view from, std::set<std::string>& away) {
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
            const auto answer = question(at, {{"put", letter.line()}}, letter.bytes);
            if (!answer) {
                away.insert(at);
                return false;
            }
            if (answer->value("took", false)) {
                contacts.passed(letter.to);
                if (own) system.went(letter, at);
                return true;
            }
            if (answer->value("no", std::string{}) != no::key) return false;
            const auto card = oself::text_in(*answer, "card");
            if (!card || !learn(letter.to, *card)) return false;
            if (own) system.stays(letter, *card);
            return true;
        };
        const auto there = way(self, node ? letter.to : std::string{}, reach ? reach->inbox : std::vector<std::string>{}, {});
        if (std::ranges::any_of(there, offer)) return true;
        // Its receiver takes its letters here.
        if (reach && std::ranges::contains(reach->inbox, self) && system.takes(letter.to) && keeps(letter, own ? self : std::string{from})) {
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
            const bool done = !letter || carry(*letter, from, away);
            const std::scoped_lock held{lock};
            const auto key = std::format("{}/{}", name, digest);
            if (done) {
                out.drop(name, digest);
                due.erase(key);
            } else if (const auto it = due.find(key); it != due.end()) {
                it->second.rest = std::clamp(it->second.rest * 2, bounds.again, bounds.seldom);
                it->second.next = Clock::now() + it->second.rest;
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
                if (now - minute >= kIdle) {
                    static_cast<void>(kept.forget_old(system.now()));
                    for (auto& letter : out.forget_old(system.now())) {
                        due.erase(std::format("{}/{}", letter.to, letter.digest()));
                        ended.push_back(std::move(letter));
                    }
                    std::erase_if(due, [&](const auto& one) { return !out.holds(one.first.substr(0, one.first.find('/')), one.first.substr(one.first.find('/') + 1)); });
                    std::erase_if(asks, [&](const auto& one) { return one.second.use_count() == 1 && now - one.second->used > kIdle; });
                    std::erase_if(passed_on, [&](const auto& one) { return now - one.second.first > kIdle; });
                    held.unlock();
                    static_cast<void>(contacts.lived(std::chrono::duration_cast<milliseconds>(now - minute)));
                    contacts.save();
                    minute = now;
                    held.lock();
                }
                auto next = minute + kIdle;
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
                Lines lines{std::move(*way)};
                fetch_from(node);
                hears_of(lines, node);
                const std::scoped_lock held{lock};
                waiting.erase(node);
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
        if (auto path = answer_path(std::move(*way), proof, system.now(), bounds.opens)) serve(std::move(*path));
    }

    void fetch_from(const std::string& node) {
        const auto now = system.now();
        for (const auto& subject : system.subjects()) {
            const auto says = system.sign(subject, {.kind = std::string{openferry::kind::takes}, .from = subject, .to = {node}, .when = now,
                                                    .until = now + std::chrono::milliseconds{std::chrono::hours{1}}.count(), .body = {{"node", self}}});
            if (!says) continue;
            const Json asked {{"take", subject}, {"by", system.card(subject) + says->text()}};
            for (std::size_t came = kAtATime; came == kAtATime && !is_over();) {
                came = over_letters<std::size_t>(node, [&](Lines& lines) -> std::optional<std::size_t> {
                    const auto answer = lines.say(asked) ? lines.object(bounds.answers) : std::nullopt;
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
        {
            const std::scoped_lock held{lock};
            std::size_t all = 0;
            for (const auto n : paths | std::views::values) all += n;
            if (over || all >= bounds.paths) return;
            ++paths[""];    // nobody yet
        }
        crew.start([this, raw = std::make_shared<Way>(seen(std::move(raw)))] {
            if (auto path = answer_path(std::move(*raw), proof, system.now(), bounds.opens)) serve(std::move(*path));
            leaves("");
        });
    }
    void leaves(std::string_view peer) {
        const std::scoped_lock held{lock};
        const auto it = paths.find(peer);
        if (it != paths.end() && --it->second == 0) paths.erase(it);
    }

    void serve(std::unique_ptr<Path> path) {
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
        if (const auto first = lines.object(bounds.answers)) serves(lines, peer, *first);
        leaves(peer);
    }

    void serves(Lines& lines, const std::string& peer, const Json& first) {
        const auto what = openferry::path_for(oself::text_in(first, "for").value_or(""));
        if (!what) return static_cast<void>(lines.say(refuses(no::unknown)));
        switch (*what) {
            case openferry::For::letters: return letters(lines, peer);
            case openferry::For::wait: return waits(lines, peer);
            case openferry::For::relay: return relays(lines, peer, oself::text_in(first, "to").value_or(""));
            case openferry::For::relayed: return meets(lines, peer, oself::text_in(first, "id").value_or(""));
            case openferry::For::content: return contents(lines, peer);
            case openferry::For::bus:
                if (const auto takes = system.bus(peer); !takes) static_cast<void>(lines.say(refuses(no::unknown)));
                else if (lines.say(yes())) takes(lines.rest());
        }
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
        if (system.takes(letter.to) && (!reach || std::ranges::contains(reach->inbox, self))) return keeps(letter, from) ? Json{{"took", true}} : refuses(no::full);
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
        const bool may  = system.takes(name) && read && !read->cards.empty() && read->rest.size() == 1 && learn(name, by);
        const auto known = may ? contacts.find(name) : std::nullopt;
        const auto says  = known ? known->check(read->rest.front().text(), now) : oself::Result<oself::Statement>{std::unexpected(openself::Fault::author)};
        if (!says || says->kind != openferry::kind::takes || !std::ranges::contains(says->to, self) || oself::text_in(says->body, "node") != peer) return lines.say(refuses(no::nobody));
        contacts.passed(name);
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
        return std::ranges::all_of(all, [&](const Letter& letter) { return lines.say(letter.line()) && lines.write(letter.bytes); });
    }

    // Of one name only, and never whom else it knows. One that does not want to be introduced is as one that is not known.
    Json knows(const std::string& peer, const std::string& name, int turns) {
        if (auto own = system.card(name); !own.empty()) return {{"card", with_nodes(std::move(own))}};
        const auto told = [&]() -> std::optional<Json> {
            const auto known = contacts.find(name);
            if (!known || (!known->card().introduce && !system.takes(name))) return std::nullopt;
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
bool Ferry::send(const Letter& letter) { return impl_->put_out(letter, {}); }
Contacts& Ferry::contacts() { return impl_->contacts; }

void Ferry::heard(std::string at) {
    auto& of = *impl_;
    of.crew.start([&of, at = std::move(at)] {
        const auto maker = std::ranges::find(of.makers, std::string_view{"tcp"}, [](const auto& m) { return m->by(); });
        auto       way   = maker == of.makers.end() ? std::unexpected(std::string{}) : (*maker)->reach(at, of.bounds.opens);
        if (!way) return;
        const auto nodes = of.system.domain().nodes;
        const auto path  = open_path(of.seen(std::move(*way)), of.proof, [&](const oself::Card& is) { return std::ranges::contains(nodes, is.name()); }, of.system.now(), of.bounds.opens);
        if (!path) return;
        // Where it is comes first: whoever finds that it is known can reach it.
        {
            const std::scoped_lock held{of.lock};
            of.near.insert_or_assign((*path)->name(), at);
        }
        of.met((*path)->peer());
        {
            const std::scoped_lock held{of.lock};
            ++of.changes;
            for (auto& one : of.due | std::views::values) one = {};
        }
        of.wakes.notify_all();
    });
}

std::optional<oself::Known> Ferry::ask(std::string_view name) {
    static_cast<void>(impl_->ask(name, openferry::turns));
    return impl_->contacts.find(name);
}

std::expected<Way, std::string> Ferry::open(std::string_view node, openferry::For what, Json more) {
    // What it answers where it was reached holds by any other way as well.
    auto path = impl_->direct(node);
    return impl_->opened(path ? std::move(path) : impl_->relayed(node), what, std::move(more));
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
    {
        const std::scoped_lock held{impl_->lock};
        ++impl_->changes;
        for (auto& one : impl_->due | std::views::values) one = {};
    }
    impl_->wakes.notify_all();
}

Ferry::Stands Ferry::stands() const {
    Stands out;
    out.contacts = impl_->contacts.size();
    const std::scoped_lock held{impl_->lock};
    out.waiting = impl_->out.size();
    out.kept    = impl_->kept.size();
    for (const auto n : impl_->paths | std::views::values) out.paths += n;
    out.inboxes.assign(impl_->waiting.begin(), impl_->waiting.end());
    return out;
}

}  // namespace luban::oferry

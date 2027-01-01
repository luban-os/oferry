// Nodes that send one another letters: in one program, over ways that are no network, over TCP on this computer, and by datagrams over the tests'
// network (tests/support), where they are behind routers.
import std;
import luban.oferry;
import luban.oferry.quic;
import luban.oferry.testing.net;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace oferry = luban::oferry;
namespace oself  = luban::oself;
namespace fs     = std::filesystem;
namespace net    = mcpplibs::os::net;
using oferry::Json;
using oferry::Letter;
using oferry::milliseconds;
using namespace std::chrono_literals;

namespace {

constexpr std::int64_t kDay = 86'400'000;

std::int64_t now_ms() { return std::chrono::duration_cast<milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }
oself::Bytes32 seed(std::string_view name) { return *oself::bytes32(oself::sha256(name)); }

bool eventually(const std::function<bool()>& is, milliseconds most = 20s) {
    for (const auto until = std::chrono::steady_clock::now() + most; std::chrono::steady_clock::now() < until; std::this_thread::sleep_for(5ms))
        if (is()) return true;
    return is();
}

// A place on the test's network, as oferry takes datagrams.
class Place final : public oferry::Udp {
public:
    explicit Place(std::unique_ptr<oferry::testing::Net::Place> of) : of_(std::move(of)) {}
    oferry::Endpoint here() const override { return of_->here(); }
    void send(const oferry::Endpoint& to, std::span<const std::byte> bytes) override { of_->send(to, bytes); }
    std::optional<std::size_t> receive(std::span<std::byte> into, oferry::Endpoint& from, std::chrono::nanoseconds most) override { return of_->receive(into, from, most); }
    void wake() override { of_->wake(); }

private:
    std::unique_ptr<oferry::testing::Net::Place> of_;
};

// Which node is reached at which address, and by whom not.
struct World {
    std::mutex                                       lock;
    std::map<std::string, oferry::Ferry*>            at;
    std::set<std::pair<std::string, std::string>>    apart;    // (from, to): that way there is none
    std::set<std::pair<std::string, std::string>>    silent;   // and nobody says so: it is waited for in vain
    std::vector<std::string>                         seen;     // all bytes that went anywhere
    std::map<std::string, oferry::Endpoint>          answering;    // where datagrams reach the nodes that others come to

    void separate(const std::string& from, const std::string& to) {
        const std::scoped_lock held{lock};
        apart.emplace(from, to);
    }
    void swallow(const std::string& from, const std::string& to) {
        const std::scoped_lock held{lock};
        silent.emplace(from, to);
    }
};

// Another way of reaching somebody than TCP: the node knows nothing of it but this.
class Memory final : public oferry::Maker {
public:
    Memory(World& world, std::string self) : world_(world), self_(std::move(self)) {}
    std::string_view by() const override { return "memory"; }
    std::vector<oferry::Endpoint> datagrams(std::string_view to) override {
        const std::scoped_lock held{world_.lock};
        const auto it = world_.answering.find(std::string{to});
        return it == world_.answering.end() ? std::vector<oferry::Endpoint>{} : std::vector{it->second};
    }
    std::expected<oferry::Way, std::string> reach(std::string_view to, milliseconds most, std::stop_token enough) override {
        {
            std::unique_lock held{world_.lock};
            if (world_.silent.contains({self_, std::string{to}})) {
                std::condition_variable_any never;
                never.wait_for(held, enough, most, [] { return false; });
                return std::unexpected("it did not answer in time");
            }
        }
        const std::scoped_lock held{world_.lock};
        const auto it = world_.at.find(std::string{to});
        if (it == world_.at.end() || world_.apart.contains({self_, std::string{to}})) return std::unexpected("there is no way there");
        auto [here, there] = oferry::two_ends();
        it->second->came(std::move(there));
        return std::move(here);
    }

private:
    World&      world_;
    std::string self_;
};

struct Subject {
    oself::Signer                key;
    oself::KeyLine               line;
    std::vector<oferry::SealKey> seals {oferry::new_seal_key()};    // the current one last
    std::uint64_t                n { 0 };

    Subject(openself::Subject what, std::string_view name) : key(oself::signer(seed(name))), line(*oself::begin(what, key, oself::hex(seed("next")), 1'790'000'000'000)) {}
    const std::string& name() const { return line.name(); }
};

// One system: a node and an agent of it.
class Computer final : public oferry::System {
public:
    World&                   world;
    std::string              called;
    Subject                  is, agent;
    fs::path                 root;
    std::mutex               lock;
    std::vector<std::string> inboxes;    // where the agent takes its letters
    std::vector<std::string> in_domain, expected;
    std::int64_t             ahead { 0 };    // of its clock
    std::atomic<int>         sought { 0 };
    std::optional<oself::Bytes32> secret;
    std::set<std::string>    takes_for;
    bool                     relay { false }, introduce { false }, closed { false };
    std::vector<std::string> got, at_whom;                                             // what came to the agent; who took what it wrote
    std::vector<std::pair<std::string, std::string>> back;                              // what is to be sealed again, or is over
    std::map<std::string, std::string> things;
    std::vector<oferry::At>  where;
    // Its datagrams, where it has some: on the test's network, behind a router or not; and whether others come to it there.
    struct Datagrams {
        oferry::testing::Net*                    net { nullptr };
        oferry::Endpoint                         at;
        std::shared_ptr<oferry::testing::Router> behind;
        bool                                     answers { false };
    };
    Datagrams                datagrams;
    std::atomic<bool>        slow { false };    // what is fetched of it comes a piece at a time
    std::unique_ptr<oferry::Ferry> ferry;

    Computer(World& world, std::string name)
        : world(world), called(std::move(name)), is(openself::Subject::node, called), agent(openself::Subject::agent, called + "'s agent"),
          root(fs::temp_directory_path() / std::format("oferry-{:x}-{}", std::random_device{}(), called)) {
        card(is.name()), card(agent.name());
    }
    ~Computer() override {
        away();
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    void there(oferry::Bounds bounds = quick()) {
        std::vector<std::unique_ptr<oferry::Maker>> makers;
        makers.push_back(std::make_unique<Memory>(world, called));
        makers.push_back(oferry::tcp());
        ferry = std::make_unique<oferry::Ferry>(root, *this, std::move(makers), bounds);
        if (datagrams.net) ferry->datagrams(std::make_unique<Place>(datagrams.net->at(datagrams.at, datagrams.behind)), datagrams.answers);
        const std::scoped_lock held{world.lock};
        if (datagrams.answers) world.answering[called] = datagrams.at;
        world.at[called] = ferry.get();
    }
    void away() {
        {
            const std::scoped_lock held{world.lock};
            world.at.erase(called);
        }
        ferry.reset();
    }
    static oferry::Bounds quick() { return {.opens = 5s, .answers = 5s, .again = 100ms, .seldom = 400ms, .looks = 1s, .settles = 0ms, .direct_again = 500ms}; }

    // The card of somebody, and of the nodes of their inbox, lay beside a work.
    void meets(Computer& other, bool agent_too = true) {
        const auto now = now_ms();
        expect(ferry->contacts().take(other.card(other.is.name()), now).has_value());
        if (agent_too) expect(ferry->contacts().take(other.card(other.agent.name()), now).has_value());
    }
    // As who writes would: the newest card is asked for, and the letter sealed by it.
    bool write(const std::string& to, std::string_view text, bool ask = true) {
        const auto known = ask ? ferry->ask(to) : ferry->contacts().find(to);
        const auto reach = known ? oferry::read_reach(known->card().statement.body, now()) : oferry::Result<oferry::Reach>{std::unexpected(openferry::Fault::closed)};
        if (!reach || reach->key.empty()) return false;
        const auto says = oself::signed_by({.kind = "say", .from = agent.name(), .to = {to}, .when = now(), .until = now() + kDay, .body = {{"text", text}}}, agent.key);
        return ferry->send(*oferry::seal(ferry->cards_of(agent.name()) + says->text(), to, reach->key, now() + openferry::kept.count()));
    }
    std::size_t count(std::string_view text) {
        const std::scoped_lock held{lock};
        return static_cast<std::size_t>(std::ranges::count(got, text));
    }

    std::int64_t now() override {
        const std::scoped_lock held{clock_};
        return now_ms() + ahead;
    }
    void sleeps(milliseconds most) {
        const std::scoped_lock held{clock_};
        ahead += most.count();
    }
    std::vector<std::string> expects() override { return expected; }
    void seeks() override { ++sought; }
    std::string node() override { return is.name(); }
    std::vector<std::string> subjects() override { return {is.name(), agent.name()}; }
    std::string card(std::string_view of) override {
        const std::scoped_lock held{lock};
        auto* one = of == is.name() ? &is : of == agent.name() ? &agent : nullptr;
        if (!one) return {};
        Json more;
        if (!closed) more["seal"] = {{"key", one->seals.back().key}, {"until", now_ms() + kDay}};
        if (one == &agent) more["inbox"] = inboxes.empty() ? std::vector{is.name()} : inboxes;
        else {
            more["inbox"] = inboxes;
            more["at"]    = Json::array({{{"by", "carrier-pigeon"}, {"to", "the roof"}}, {{"by", "memory"}, {"to", called}}});
            for (const auto& at : where) more["at"].push_back({{"by", at.by}, {"to", at.to}});
        }
        return oself::write_card(one->line, {.n = ++one->n, .called = called, .answers = {}, .introduce = introduce, .more = more}, now_ms(), std::chrono::days{30}, one->key)->text();
    }
    std::optional<oself::Statement> sign(std::string_view of, oself::Statement what) override { return oself::signed_by(std::move(what), of == is.name() ? is.key : agent.key); }
    oferry::Domain domain() override {
        const std::scoped_lock held{lock};
        return {in_domain, secret};
    }
    std::vector<std::string> inbox() override {
        const std::scoped_lock held{lock};
        return inboxes;
    }
    bool takes(std::string_view of) override {
        const std::scoped_lock held{lock};
        return takes_for.contains(std::string{of});
    }
    bool relays(std::string_view, std::string_view) override { return relay; }
    oferry::Given given(const Letter& letter, std::string_view) override {
        {
            const std::scoped_lock held{lock};
            for (const auto* one : {&is, &agent})
                for (const auto& key : one->seals)
                    if (const auto text = oferry::open(letter, key)) {
                        const auto said = oself::read_all(*text);
                        if (!heard_.insert(said->back().digest).second) return {.took = true, .card = {}};    // it came before
                        got.push_back(said->back().body.value("text", ""));
                        return {.took = true, .card = {}};
                    }
        }
        return {.took = false, .card = card(letter.to)};
    }
    void went(const Letter&, std::string_view to) override {
        const std::scoped_lock held{lock};
        at_whom.emplace_back(to);
    }
    void stays(const Letter& letter, std::string_view card) override {
        const std::scoped_lock held{lock};
        back.emplace_back(letter.to, card);
    }
    std::optional<oferry::Content> content(std::string_view, std::string_view digest) override {
        const auto it = things.find(std::string{digest});
        if (it == things.end()) return std::nullopt;
        return oferry::Content{it->second.size(), [this, left = it->second]() mutable {
            if (slow) std::this_thread::sleep_for(20ms);
            auto piece = left.substr(0, 100'000);
            left.erase(0, piece.size());
            return piece;
        }};
    }
    std::function<void(oferry::Way)> bus(std::string_view) override {
        return [](oferry::Way way) {
            oferry::Lines lines{std::move(way)};
            while (const auto line = lines.line(60s)) static_cast<void>(lines.write("heard " + *line + "\n"));
        };
    }

private:
    std::set<std::string> heard_;
    std::mutex            clock_;
};

}  // namespace

UTest Ferry__ALetterGetsToWhoeverIsThere{"Ferry.ALetterGetsToWhoeverIsThere", clause{"OFERRY-LETTERS"}, clause{"OFERRY-MAKERS"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"};
    a.there(), b.there();
    a.meets(b);
    expect(a.write(b.agent.name(), "hello"));
    expect(eventually([&] { return b.count("hello") == 1; }));
    expect(eventually([&] { return a.at_whom == std::vector{b.is.name()}; }) && eq(a.ferry->stands().waiting, 0uz));
    expect(b.ferry->contacts().find(a.is.name()).has_value()) << "whoever came over a path is known";
}};

UTest Ferry__WhoeverIsAwayFindsTheirLetters{"Ferry.WhoeverIsAwayFindsTheirLetters", clause{"OFERRY-LETTERS"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"}, office{world, "office"};
    b.inboxes        = {office.is.name()};
    office.takes_for = {b.agent.name(), b.is.name()};
    a.there(), b.there(), office.there();
    b.meets(office, false), a.meets(office, false), a.meets(b), office.meets(b);
    b.ferry->changed();
    expect(eventually([&] { return b.ferry->stands().inboxes.size() == 1; }));
    // It is there: what comes to the office is told at once.
    expect(a.write(b.agent.name(), "while you were there"));
    expect(eventually([&] { return b.count("while you were there") == 1; }));
    // One that has it says so afterwards; one that ends in between is given it once more.
    expect(eventually([&] { return office.ferry->stands().kept == 0; }));
    b.away();
    for (int i = 0; i < 100; ++i) expect(a.write(b.agent.name(), std::format("letter {}", i), i % 10 == 0));
    expect(eventually([&] { return office.ferry->stands().kept == 100; }));
    // The one that keeps them ends as well, and they lie where they lay; it could not read one of them.
    for (const auto& file : fs::recursive_directory_iterator{office.root / "kept"})
        if (file.is_regular_file()) {
            std::ifstream in {file.path(), std::ios::binary};
            const std::string text{std::istreambuf_iterator<char>(in), {}};
            expect(!text.contains("letter ") && !text.contains(a.agent.name()));
        }
    office.away();
    office.there();
    b.there();
    expect(eventually([&] { return b.got.size() >= 101; })) << b.got.size();
    for (int i = 0; i < 100; ++i) expect(eq(b.count(std::format("letter {}", i)), 1uz)) << i;
    expect(eventually([&] { return office.ferry->stands().kept == 0; }));
}};

// Nobody says that somebody is there now: the letter is tried again when its time has come, and not when all is looked at.
UTest Ferry__ALetterIsTriedAgainInItsTime{"Ferry.ALetterIsTriedAgainInItsTime", clause{"OFERRY-LETTERS"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"};
    auto     bounds = Computer::quick();
    bounds.looks    = 1min;
    a.there(bounds), b.there(bounds);
    a.meets(b);
    b.away();
    expect(a.write(b.agent.name(), "later", false));
    std::this_thread::sleep_for(500ms);
    expect(eq(b.count("later"), 0uz) && eq(a.ferry->stands().waiting, 1uz));
    b.there(bounds);
    expect(eventually([&] { return b.count("later") == 1; }));
}};

UTest Ferry__WhatWasBegunGoesOn{"Ferry.WhatWasBegunGoesOn", clause{"OFERRY-LETTERS"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"};
    a.there(), b.there();
    a.meets(b);
    b.away();
    for (int i = 0; i < 20; ++i) expect(a.write(b.agent.name(), std::format("{}", i), false));
    std::this_thread::sleep_for(150ms);
    a.away();    // with all of them on their way
    a.there(), b.there();
    // Both end in the middle, again and again.
    for (int i = 0; i < 6; ++i) {
        std::this_thread::sleep_for(milliseconds{7 * i});
        auto& one = i % 2 ? a : b;
        one.away();
        one.there();
    }
    expect(eventually([&] { return b.got.size() >= 20; })) << b.got.size();
    for (int i = 0; i < 20; ++i) expect(eq(b.count(std::to_string(i)), 1uz)) << i;
}};

UTest Ferry__OnesOwnNodeSendsItOn{"Ferry.OnesOwnNodeSendsItOn", clause{"OFERRY-LETTERS"}, [] {
    World    world;
    Computer a{world, "laptop"}, home{world, "home"}, b{world, "b"}, c{world, "c"};
    a.in_domain = home.in_domain = {a.is.name(), home.is.name()};
    a.there(), home.there(), b.there(), c.there();
    a.meets(home, false), a.meets(b), a.meets(c), home.meets(b), home.meets(a, false);
    // The laptop reaches its home only.
    world.separate("laptop", "b"), world.separate("laptop", "c");
    expect(a.write(b.agent.name(), "by way of home", false));
    expect(eventually([&] { return b.count("by way of home") == 1; }));
    expect(eventually([&] { return a.at_whom == std::vector{home.is.name()}; }));
    // Somebody else's node passes nothing on for one it does not know.
    b.meets(c);
    world.separate("b", "c");
    expect(b.write(c.agent.name(), "to nobody", false));
    std::this_thread::sleep_for(400ms);
    expect(eq(c.count("to nobody"), 0uz) && eq(b.ferry->stands().waiting, 1uz)) << "it stays with whoever wrote it";
    {
        const std::scoped_lock held{world.lock};
        world.apart.erase({"b", "c"});
    }
    b.ferry->changed();
    expect(eventually([&] { return c.count("to nobody") == 1; }));
}};

UTest Ferry__AKeyThatIsNoMoreIsSaid{"Ferry.AKeyThatIsNoMoreIsSaid", clause{"OFERRY-LETTERS"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"};
    a.there(), b.there();
    a.meets(b);
    b.agent.seals = {oferry::new_seal_key()};
    expect(a.write(b.agent.name(), "with the old key", false));
    expect(eventually([&] { const std::scoped_lock held{a.lock}; return a.back.size() == 1; }));
    expect(eq(a.back.front().first, b.agent.name()) && !a.back.front().second.empty());
    expect(eventually([&] { return a.ferry->stands().waiting == 0; }));    // whoever is told is told before the letter goes
    expect(a.write(b.agent.name(), "with the new key", false)) << "the newest card came with the answer";
    expect(eventually([&] { return b.count("with the new key") == 1; }));
}};

UTest Ferry__TwoBehindWallsMeetWhereBothCome{"Ferry.TwoBehindWallsMeetWhereBothCome", clause{"OFERRY-RELAY"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"}, office{world, "office"};
    b.inboxes    = {office.is.name()};
    office.relay = true;
    a.there(), b.there(), office.there();
    a.meets(office, false), a.meets(b), b.meets(office, false);
    world.separate("a", "b"), world.separate("office", "b"), world.separate("b", "a");
    b.ferry->changed();
    expect(eventually([&] { return b.ferry->stands().inboxes.size() == 1; }));
    std::string large(3'000'000, 'x');
    for (std::size_t i = 0; i < large.size(); i += 97) large[i] = static_cast<char>(i);
    b.things[oself::sha256(large)] = large;
    std::string got;
    const auto done = a.ferry->fetch(b.is.name(), oself::sha256(large), 10'000'000, [&](std::string_view piece) { got += piece; return true; });
    expect(done.has_value() && got == large) << (done ? "" : done.error());
    // Two at once, both ways.
    auto bus = a.ferry->open(b.is.name(), openferry::For::bus);
    expect(fatal(bus.has_value())) << (bus ? "" : bus.error());
    oferry::Lines lines{std::move(*bus)};
    expect(lines.write("one\ntwo\n") && eq(lines.line(5s).value_or(""), std::string{"heard one"}) && eq(lines.line(5s).value_or(""), std::string{"heard two"}));
    office.relay = false;
    const auto refused = a.ferry->open(b.is.name(), openferry::For::bus);
    expect(!refused && eq(refused.error(), std::string{"away"}));
}};

// Of two that work together one is behind a wall, and there is no third: it takes its letters at the other, and that one, which
// cannot come to it, has all it needs of it by what it waits on.
UTest Ferry__OneBehindAWallTakesItsLettersAtTheOther{"Ferry.OneBehindAWallTakesItsLettersAtTheOther", clause{"OFERRY-RELAY"}, clause{"OFERRY-LETTERS"}, [] {
    World    world;
    Computer home{world, "home"}, away{world, "away"};
    home.takes_for = {away.agent.name(), away.is.name()};
    home.there(), away.there();
    world.separate("home", "away");
    away.meets(home), home.meets(away);
    // What it says before it is known where it takes its letters lies here, and goes as soon as that is said.
    expect(home.write(away.agent.name(), "the first", false));
    expect(eventually([&] { return home.ferry->stands().waiting == 1; }));
    {
        const std::scoped_lock held{away.lock};
        away.inboxes = {away.is.name(), home.is.name()};
    }
    away.ferry->changed();
    expect(eventually([&] { return away.count("the first") == 1; })) << home.ferry->stands().waiting << home.ferry->stands().kept;
    expect(home.write(away.agent.name(), "the second", false) && eventually([&] { return away.count("the second") == 1; }));
    expect(eventually([&] { return home.ferry->stands().waiting == 0 && home.ferry->stands().kept == 0; }));
    expect(std::ranges::contains(home.at_whom, home.is.name())) << "it was taken where its receiver looks";
    // And what goes with a statement is had from there.
    away.things[oself::sha256("a file")] = "a file";
    std::string got;
    const auto  done = home.ferry->fetch(away.is.name(), oself::sha256("a file"), 100, [&](std::string_view piece) { got += piece; return true; });
    expect(done.has_value() && eq(got, "a file")) << (done ? "" : done.error());
    away.away();
    expect(!home.ferry->open(away.is.name(), openferry::For::content).has_value());
}};

// A node of another owner takes letters for those it knows. It knows the node of the two, and none of their agents: what each of these
// says itself, that its letters are taken by a node, is enough.
UTest Ferry__WhoeverKnowsANodeTakesLettersForItsAgents{"Ferry.WhoeverKnowsANodeTakesLettersForItsAgents", clause{"OFERRY-LETTERS"}, clause{"OFERRY-STRANGERS"}, [] {
    World    world;
    Computer ada{world, "ada"}, bob{world, "bob"}, post{world, "post"};
    post.takes_for = {ada.is.name(), bob.is.name()};
    ada.inboxes = {ada.is.name(), post.is.name()}, bob.inboxes = {bob.is.name(), post.is.name()};
    ada.there(), bob.there(), post.there();
    for (const auto* from : {"ada", "bob", "post"})
        for (const auto* to : {"ada", "bob"}) world.separate(from, to);
    ada.meets(post, false), bob.meets(post, false);
    ada.ferry->changed(), bob.ferry->changed();
    expect(eventually([&] { return ada.ferry->stands().inboxes.size() == 1 && bob.ferry->stands().inboxes.size() == 1; }));
    bob.meets(ada);
    expect(bob.write(ada.agent.name(), "from behind a wall") && eventually([&] { return ada.count("from behind a wall") == 1; })) << post.ferry->stands().kept;
    // Whom nobody that is known speaks for is kept for by nobody; and whoever wrote sees which node said that.
    Computer eve{world, "eve"};
    expect(bob.ferry->contacts().take(eve.card(eve.agent.name()), now_ms()).has_value());
    eve.inboxes = {post.is.name()};
    expect(bob.ferry->contacts().take(eve.card(eve.agent.name()), now_ms()).has_value() && bob.write(eve.agent.name(), "nobody has it", false));
    expect(eventually([&] { return bob.ferry->stands().why.contains(eve.agent.name()); }));
    const auto why = bob.ferry->stands().why[eve.agent.name()];
    expect(eq(why.node, post.is.name()) && eq(why.why, std::string{openferry::no::nobody})) << why.node << why.why;
}};

// One way to a node says nothing at all, as an address does that another network has: the others are not kept waiting by it.
UTest Ferry__AWayThatSaysNothingKeepsNobodyWaiting{"Ferry.AWayThatSaysNothingKeepsNobodyWaiting", clause{"OFERRY-RELAY"}, [] {
    World    world;
    Computer lap{world, "lap"}, study{world, "study"}, hub{world, "hub"};
    study.inboxes = {hub.is.name()};
    hub.relay = true, hub.introduce = true, study.introduce = true;
    lap.there(), study.there(), hub.there();
    lap.meets(hub, false), study.meets(hub, false), lap.meets(study);
    expect(eventually([&] { return study.ferry->stands().inboxes.size() == 1; }));
    world.swallow("lap", "study"), world.separate("hub", "study");
    const auto took = [&](auto does) {
        const auto from = std::chrono::steady_clock::now();
        expect(does());
        return std::chrono::duration_cast<milliseconds>(std::chrono::steady_clock::now() - from);
    };
    const auto opens = [&] { return lap.ferry->open(study.is.name(), openferry::For::bus).has_value(); };
    const auto first = took(opens), asks = took([&] { return lap.ferry->ask(study.is.name()).has_value(); });
    // The quickest of three: a computer at work on something else is slow once, and a way that is waited for is each time.
    const auto second = std::min({took(opens), took(opens), took(opens)});
    expect(first < 2s && asks < 2s) << first.count() << asks.count();
    expect(second < 240ms) << "an address that did not answer comes after the others: " << second.count();
    // And whoever ends does not wait for it either.
    static_cast<void>(lap.ferry->send({.to = study.is.name(), .until = now_ms() + kDay, .key = oself::hex(seed("no key")), .size = 1, .bytes = "x"}));
    std::this_thread::sleep_for(50ms);
    expect(took([&] { lap.away(); return true; }) < 1s);
}};

// A computer that slept is somewhere else, or was away for longer than whoever it was connected to waited: its paths are made anew.
UTest Ferry__WhoeverSleptBeginsAnew{"Ferry.WhoeverSleptBeginsAnew", clause{"OFERRY-LETTERS"}, [] {
    World    world;
    Computer lap{world, "lap"}, hub{world, "hub"};
    lap.inboxes = {hub.is.name()};
    hub.takes_for = {lap.is.name(), lap.agent.name()};
    lap.there(), hub.there();
    lap.meets(hub, false);
    expect(eventually([&] { return lap.ferry->stands().inboxes.size() == 1; }));
    lap.sleeps(1h);
    expect(eventually([&] { return lap.sought.load() == 1; }));
    expect(eventually([&] { return lap.ferry->stands().inboxes.size() == 1; }));
    std::this_thread::sleep_for(1200ms);
    expect(eq(lap.sought.load(), 1)) << "it did not sleep again";
}};

// One whose clock is wrong is let in by nobody: both are told, and it is as if nothing had been once the clock is right.
UTest Ferry__AClockThatIsWrongIsSaid{"Ferry.AClockThatIsWrongIsSaid", clause{"OFERRY-PATH"}, clause{"OFERRY-LETTERS"}, [] {
    for (const milliseconds by : {milliseconds{1h}, milliseconds{-50h}}) {
        World    world;
        Computer lap{world, "lap"}, hub{world, "hub"};
        lap.inboxes = {hub.is.name()};
        hub.takes_for = {lap.is.name(), lap.agent.name()};
        lap.sleeps(by);
        lap.there(), hub.there();
        lap.meets(hub), hub.meets(lap);
        const auto path = lap.ferry->open(hub.is.name(), openferry::For::bus);
        expect(!path && eq(path.error(), openferry::no::clock)) << (path ? "" : path.error());
        const auto far = [&](Computer& at, Computer& of) {
            const auto clocks = at.ferry->stands().clocks;
            const auto it     = clocks.find(of.is.name());
            return it == clocks.end() ? 0h : std::chrono::round<std::chrono::hours>(it->second);
        };
        // From where it is said to whoever comes it is exact; who hears a proof knows it is so much at least, which is good for a day.
        if (by > 0ms) expect(eq(far(lap, hub), -1h) && eventually([&] { return far(hub, lap) == 1h; })) << far(lap, hub);
        else expect(eventually([&] { return far(hub, lap) <= -25h || far(lap, hub) >= 25h; })) << far(lap, hub) << far(hub, lap);
        expect(lap.ferry->stands().inboxes.empty() && lap.write(hub.agent.name(), "early", false));
        expect(eventually([&] {
            const auto why = lap.ferry->stands().why;
            const auto it  = why.find(hub.agent.name());
            return it != why.end() && it->second.why == openferry::no::clock;
        }));
        expect(eq(hub.count("early"), 0u));
        lap.sleeps(-by);
        expect(eventually([&] { return lap.ferry->stands().inboxes.size() == 1; }));
        expect(eventually([&] { return hub.count("early") == 1; })) << "what was written while the clock was wrong goes as well";
        expect(lap.ferry->stands().clocks.empty() && hub.ferry->stands().clocks.empty());
    }
}};

// A computer that starts with a wrong clock, and has it set a moment later, loses no letter: neither those of others nor its own.
UTest Ferry__AClockThatIsSetLosesNoLetter{"Ferry.AClockThatIsSetLosesNoLetter", clause{"OFERRY-LETTERS"}, [] {
    for (const milliseconds by : {milliseconds{24h * 30}, milliseconds{-24h * 30}}) {
        World    world;
        Computer lap{world, "lap"}, hub{world, "hub"}, far{world, "far"};
        lap.inboxes = {hub.is.name()};
        hub.takes_for = {lap.agent.name()};
        auto bounds = Computer::quick();
        bounds.settles = 4s;
        hub.there(bounds), far.there(), lap.there();
        far.meets(hub), far.meets(lap), hub.meets(lap), lap.meets(hub);
        lap.away();
        expect(far.write(lap.agent.name(), "for later", false) && eventually([&] { return hub.ferry->stands().kept == 1; }));
        expect(hub.write(lap.agent.name(), "of the one that keeps it", false));
        hub.away();
        hub.sleeps(by);
        hub.there(bounds);
        std::this_thread::sleep_for(2500ms);    // it looked twice at what is over
        hub.sleeps(-by);
        std::this_thread::sleep_for(1500ms);
        lap.there();
        expect(eventually([&] { return lap.count("for later") == 1 && lap.count("of the one that keeps it") == 1; })) << by << lap.count("for later") << lap.count("of the one that keeps it");
    }
}};

// One waits at the other before that one has heard of whoever it takes letters for: it is told of the first letter all the same.
UTest Ferry__WhoeverWaitsBeforeItIsKnownIsToldLater{"Ferry.WhoeverWaitsBeforeItIsKnownIsToldLater", clause{"OFERRY-LETTERS"}, clause{"OFERRY-RELAY"}, [] {
    World    world;
    Computer home{world, "home"}, away{world, "away"};
    world.separate("home", "away");
    away.inboxes = {away.is.name(), home.is.name()};
    home.there(), away.there();
    away.meets(home);
    away.ferry->changed();
    expect(fatal(eventually([&] { return std::ranges::contains(away.ferry->stands().inboxes, home.is.name()); })));
    std::this_thread::sleep_for(300ms);    // it asked for its letters there, and was told that nobody of that name is known
    {
        const std::scoped_lock held{home.lock};
        home.takes_for = {away.agent.name()};
    }
    home.meets(away);
    expect(home.write(away.agent.name(), "are you there", false) && eventually([&] { return away.count("are you there") == 1; }));
}};

UTest Ferry__WhatIsFetchedIsWhatWasAskedFor{"Ferry.WhatIsFetchedIsWhatWasAskedFor", clause{"OFERRY-CONTENT"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"};
    a.there(), b.there();
    a.meets(b);
    const auto digest = oself::sha256("what it is");
    const auto into   = [](std::string_view) { return true; };
    b.things[digest]  = "what it is";
    expect(a.ferry->fetch(b.is.name(), digest, 100, into).has_value());
    expect(!a.ferry->fetch(b.is.name(), digest, 5, into));
    b.things[digest] = "what it was";
    expect(!a.ferry->fetch(b.is.name(), digest, 100, into));
    expect(!a.ferry->fetch(b.is.name(), oself::sha256("something else"), 100, into));
}};

UTest Ferry__SomebodyIsMetThroughSomebody{"Ferry.SomebodyIsMetThroughSomebody", clause{"OFERRY-CONTACTS"}, [] {
    World    world;
    Computer a{world, "a"}, between{world, "between"}, further{world, "further"}, c{world, "c"}, shy{world, "shy"};
    c.introduce = true;
    for (auto* one : {&a, &between, &further, &c, &shy}) one->there();
    a.meets(between, false), between.meets(further, false), further.meets(c), further.meets(shy);
    // By one that a knows, and one whom that one knows.
    expect(a.ferry->ask(c.agent.name()).has_value());
    expect(a.write(c.agent.name(), "we have not met")) << "with the cards of the nodes of its inbox";
    expect(eventually([&] { return c.count("we have not met") == 1; }));
    // Who does not want to be introduced is as somebody whom nobody knows.
    expect(!a.ferry->ask(shy.agent.name()));
    const Subject nobody{openself::Subject::agent, "nobody"};
    expect(!a.ferry->ask(nobody.name()));

    // Whatever one asks, whom a node knows, and whose it is, is not said.
    further.in_domain = {between.is.name()};
    auto way = a.ferry->open(further.is.name(), openferry::For::letters);
    expect(!way) << "a does not know it";
    a.meets(further, false);
    way = a.ferry->open(further.is.name(), openferry::For::letters);
    expect(fatal(way.has_value()));
    oferry::Lines lines{std::move(*way)};
    const auto asks = [&](const Json& question) { return lines.say(question) ? lines.object(5s).value_or(Json{}) : Json{}; };
    const auto known = asks({{"card", shy.agent.name()}}), unknown = asks({{"card", nobody.name()}});
    expect(eq(known, unknown)) << known.dump() << unknown.dump();
    for (const Json& question : {Json{{"card", "*"}}, Json{{"card", ""}}, Json{{"cards", true}}, Json{{"domain", true}}, Json{{"take", shy.agent.name()}, {"by", ""}}, Json{{"drop", Json::array()}}}) {
        const auto answer = asks(question).dump();
        for (const auto* one : {&between, &c, &shy}) expect(!answer.contains(one->is.name()) && !answer.contains(one->agent.name())) << question.dump() << answer;
    }
}};

UTest Ferry__AnotherNodeFetchesNobodysLetters{"Ferry.AnotherNodeFetchesNobodysLetters", clause{"OFERRY-STRANGERS"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"}, office{world, "office"}, thief{world, "thief"};
    b.inboxes        = {office.is.name()};
    office.takes_for = {b.agent.name(), b.is.name()};
    a.there(), office.there(), thief.there();
    a.meets(office, false), office.ferry->contacts().take(b.card(b.agent.name()), now_ms()).value(), thief.meets(office, false);
    expect(a.ferry->contacts().take(b.card(b.agent.name()), now_ms()).has_value());
    expect(a.write(b.agent.name(), "for b alone", false) && eventually([&] { return office.ferry->stands().kept == 1; }));
    auto way = thief.ferry->open(office.is.name(), openferry::For::letters);
    expect(fatal(way.has_value()));
    oferry::Lines lines{std::move(*way)};
    const auto by = [&](Subject& who, Computer& of, const std::string& to, const std::string& node) {
        const auto now = now_ms();
        return of.card(b.agent.name()) + oself::signed_by({.kind = "takes", .from = b.agent.name(), .to = {to}, .when = now, .until = now + 60'000, .body = {{"node", node}}}, who.key)->text();
    };
    // By a statement it wrote itself; one that names another node, as one that was overheard would; and one to another.
    for (const auto& text : {b.card(b.agent.name()) + by(thief.agent, thief, office.is.name(), thief.is.name()), by(b.agent, b, office.is.name(), b.is.name()), by(b.agent, b, a.is.name(), thief.is.name())}) {
        expect(lines.say({{"take", b.agent.name()}, {"by", text}}));
        expect(eq(lines.object(5s).value_or(Json{}).value("no", ""), std::string{"nobody"}));
    }
    expect(lines.say({{"drop", Json::array({"x"})}}) && lines.object(5s) && eq(office.ferry->stands().kept, 1uz));
    b.there();
    b.meets(office, false);
    b.ferry->changed();
    expect(eventually([&] { return b.count("for b alone") == 1; }));
}};

UTest Ferry__WhateverStrangersSendItGoesOn{"Ferry.WhateverStrangersSendItGoesOn", clause{"OFERRY-STRANGERS"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"};
    auto     bounds = Computer::quick();
    bounds.opens = bounds.answers = 300ms;
    a.there(), b.there(bounds);
    a.meets(b);
    std::mt19937 random{7};
    const auto noise = [&](std::size_t most) {
        std::string out(random() % most, '\0');
        for (auto& c : out) c = static_cast<char>(random());
        return out;
    };
    for (int i = 0; i < 200; ++i) {    // before anybody proved anything
        auto [here, there] = oferry::two_ends();
        b.ferry->came(std::move(there));
        static_cast<void>(here->write(noise(3000)));
    }
    expect(eventually([&] { return b.ferry->stands().paths == 0; }));
    const std::vector<std::string> begins {"{\"for\":\"letters\"}\n", "{\"for\":\"wait\"}\n", "{\"for\":\"relay\",\"to\":\"x\"}\n", "{\"for\":\"relayed\",\"id\":\"\"}\n", "{\"for\":\"content\"}\n", ""};
    const std::vector<std::string> goes {"{\"put\":{\"size\":10}}\n0123456789", "{\"put\":{\"size\":99999999}}\n", "{\"put\":[]}\n", "{\"take\":1}\n", "{\"card\":\"x\",\"turns\":9007199254740991}\n", "{\"get\":\"x\"}\n", "{\"a\":{\"a\":{\"a\":1}}}\n"};
    for (int i = 0; i < 150; ++i) {    // by a node that did
        auto way = a.ferry->open(b.is.name(), openferry::For::letters);
        if (!way) continue;
        for (int k = 0; k < 4; ++k) static_cast<void>((*way)->write(random() % 3 ? goes[random() % goes.size()] : noise(400) + "\n"));
        if (i % 3 == 0) static_cast<void>((*way)->write(begins[random() % begins.size()]));
    }
    expect(a.write(b.agent.name(), "after all that") && eventually([&] { return b.count("after all that") == 1; }));
}};

UTest Ferry__OverTcpItIsTheSame{"Ferry.OverTcpItIsTheSame", clause{"OFERRY-MAKERS"}, clause{"OFERRY-LINK"}, [] {
    World    world;
    Computer a{world, "a"}, b{world, "b"}, own{world, "own"};
    a.there(), b.there(), own.there();
    for (const auto* one : {"a", "b", "own"})
        for (const auto* other : {"a", "b", "own"}) world.separate(one, other);
    auto door = oferry::Door::open("127.0.0.1:0", [&](oferry::Way way) { b.ferry->came(std::move(way)); });
    expect(fatal(door.has_value())) << (door ? "" : door.error());
    b.where.push_back({"tcp", std::format("127.0.0.1:{}", (*door)->port())});
    a.meets(b);
    expect(a.write(b.agent.name(), "over TCP") && eventually([&] { return b.count("over TCP") == 1; }));
    const std::string large(2'000'000, 'y');
    b.things[oself::sha256(large)] = large;
    std::size_t got = 0;
    expect(a.ferry->fetch(b.is.name(), oself::sha256(large), 3'000'000, [&](std::string_view piece) { got += piece.size(); return true; }).has_value() && eq(got, large.size()));

    // One of the same domain said on the link where it listens: it is known by that, wherever its card says it is.
    own.in_domain = {b.is.name()};
    b.in_domain   = {own.is.name()};
    b.where.clear();
    own.ferry->heard(std::format("127.0.0.1:{}", (*door)->port()));
    expect(eventually([&] { return own.ferry->contacts().find(b.is.name()).has_value(); }));
    expect(own.ferry->open(b.is.name(), openferry::For::letters).has_value());
    // One that was told whose it is, and not yet who the others are, goes by the card it had with the owner's.
    Computer anew{world, "anew"};
    anew.there();
    expect(!anew.ferry->lacks());
    anew.expected = {b.is.name()};
    anew.ferry->heard(std::format("127.0.0.1:{}", (*door)->port()));
    expect(eventually([&] { return anew.ferry->contacts().find(b.is.name()).has_value(); }));
    // Somebody who is of no domain with it learns nothing by saying so: whoever opened the path ended it first.
    a.ferry->heard(std::format("127.0.0.1:{}", (*door)->port()));
    std::this_thread::sleep_for(100ms);
    expect(eq(a.ferry->contacts().size(), 2uz));
}};

namespace {

using oferry::Pairing;
using openferry::Stays;

// What the ways of a door go through, and are lost with.
struct Cable {
    std::mutex                lock;
    std::set<oferry::Stream*> all;
    void lost() {
        const std::scoped_lock held{lock};
        for (auto* one : all) one->end();
    }
};
class Through final : public oferry::Stream {
public:
    Through(oferry::Way of, Cable& cable) : of_(std::move(of)), cable_(cable) {
        const std::scoped_lock held{cable_.lock};
        cable_.all.insert(of_.get());
    }
    ~Through() override {
        const std::scoped_lock held{cable_.lock};
        cable_.all.erase(of_.get());
    }
    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override { return of_->read(into, most); }
    bool write(std::string_view bytes) override { return of_->write(bytes); }
    void end() override { of_->end(); }

private:
    oferry::Way of_;
    Cable&      cable_;
};

// Two computers at whose doors others can come in, and what a person does at each.
struct Paired {
    World                         world;
    Computer                      study {world, "study"}, laptop {world, "laptop"};
    Subject                       person {openself::Subject::person, "person"}, other {openself::Subject::person, "somebody else"};
    std::unique_ptr<oferry::Door> study_door, laptop_door;
    std::shared_ptr<Pairing>      here, there;

    Paired() {
        study.there(), laptop.there();
        const auto door = [](Computer& of) { return *oferry::Door::open("127.0.0.1:0", [&of](oferry::Way way) { of.ferry->came(std::move(way)); }); };
        study_door = door(study), laptop_door = door(laptop);
    }
    ~Paired() { study_door.reset(), laptop_door.reset(); }
    std::string at_study() const { return std::format("127.0.0.1:{}", study_door->port()); }
    std::string at_laptop() const { return std::format("127.0.0.1:{}", laptop_door->port()); }
    void pair(Pairing::Is a, Pairing::Is b, std::optional<oferry::Line> line = {}, milliseconds most = 20s) {
        a.node = study.is.name(), b.node = laptop.is.name();
        here = std::make_shared<Pairing>(std::move(a), line, std::nullopt, most), there = std::make_shared<Pairing>(std::move(b), std::nullopt, line, most);
        study.ferry->pairs(here), laptop.ferry->pairs(there);
    }
    // A path to the study by somebody who says what they like over it.
    std::unique_ptr<oferry::Lines> by_hand(Computer& who) const {
        oferry::Proof proof{who.is.name(), [&] { return who.card(who.is.name()); }, [&](oself::Statement s) { return who.sign(who.is.name(), std::move(s)); }};
        auto          way = oferry::tcp()->reach(at_study(), 5s, {});
        return std::make_unique<oferry::Lines>(std::move(*open_path(std::move(*way), proof, [](const auto&) { return true; }, now_ms(), 5s)));
    }
    // The card of a node that answers to its owner; and before it the owner's.
    static std::string cards(Computer& of, Subject& owner, bool with_owner) {
        const auto now  = now_ms();
        const auto node = oself::write_card(of.is.line, {.n = ++of.is.n, .called = of.called, .answers = owner.name(), .introduce = false, .more = Json::object()}, now, std::chrono::days{30}, of.is.key)->text();
        return with_owner ? oself::write_card(owner.line, {.n = ++owner.n, .called = "a person", .answers = {}, .introduce = false, .more = Json::object()}, now, std::chrono::days{30}, owner.key)->text() + node : node;
    }
};
std::optional<Pairing::Other> one_at(const std::shared_ptr<Pairing>& p, const std::function<bool(const Pairing::Other&)>& is, milliseconds most = 5s) {
    std::optional<Pairing::Other> out;
    static_cast<void>(eventually([&] {
        for (const auto& one : p->others())
            if (is(one)) out = one;
        return out.has_value();
    }, most));
    return out;
}
constexpr auto kAnybody = [](const Pairing::Other&) { return true; };
constexpr auto kBoth    = [](const Pairing::Other& o) { return o.here && o.there; };
constexpr auto kCards   = [](const Pairing::Other& o) { return !o.cards.empty(); };

}  // namespace

UTest Pairing__TwoBecomeOneOwnersWhereBothPersonsSaySo{"Pairing.TwoBecomeOneOwnersWhereBothPersonsSaySo", clause{"OFERRY-PAIRING"}, [] {
    Paired two;
    two.laptop.ferry->meets(two.at_study());    // which does not pair: it learns nothing
    std::this_thread::sleep_for(200ms);
    two.pair({.called = "study", .adds = true, .joins = false}, {.called = "laptop", .adds = true, .joins = true});
    expect(two.there->others().empty());
    two.laptop.ferry->meets(two.at_study()), two.study.ferry->meets(two.at_laptop());    // both at once
    const auto a = one_at(two.here, kAnybody), b = one_at(two.there, kAnybody);
    expect(fatal((a && b)));
    expect(eq(a->digits.size(), 6uz) && eq(a->digits, b->digits) && eq(a->called, std::string{"laptop"}) && eq(b->node, two.study.is.name()));
    expect(a->stays == Stays::one && b->stays == Stays::other);

    // One of the two said so: nothing follows from it at the other but that.
    const auto study = two.study.is.name(), laptop = two.laptop.is.name();
    expect(!two.here->agrees(laptop, Stays::other, Paired::cards(two.study, two.person, true))) << "that is not what follows";
    expect(two.here->agrees(laptop, Stays::one, Paired::cards(two.study, two.person, true)));
    const auto told = one_at(two.there, [](const auto& o) { return o.there; });
    expect((told && !told->here && told->cards.empty()));
    expect(!one_at(two.here, [](const auto& o) { return o.there; }, 300ms));
    expect(two.there->agrees(study, Stays::other, Paired::cards(two.laptop, two.other, false)));
    const auto done = one_at(two.here, kCards);
    expect(fatal((done && one_at(two.there, kBoth))));
    expect(eq(oself::read_all(done->cards)->size(), 1uz));
    // The one that is taken in goes by nothing before it was: it would be the node of an owner who does not know it.
    expect(!one_at(two.there, kCards, 500ms));
    two.there->added(study);
    expect(!one_at(two.there, kCards, 300ms)) << "which is not its own to say";
    two.here->added(laptop);
    two.here->end();    // whoever took it in may be done before that is said
    const auto done_there = one_at(two.there, kCards);
    expect(one_at(two.here, [](const auto& o) { return o.told; }).has_value());
    expect(fatal(done_there.has_value()));
    expect(eq(oself::read_all(done_there->cards)->size(), 2uz));
}};

// What a person agreed to is what follows. Whoever says something else afterwards, over whichever path, has ended it.
UTest Pairing__EachIsHeldToWhatItSaid{"Pairing.EachIsHeldToWhatItSaid", clause{"OFERRY-PAIRING"}, clause{"OFERRY-STRANGERS"}, [] {
    Paired two;
    two.pair({.called = "study", .adds = true, .joins = true}, {.adds = true, .joins = true});
    Computer turns{two.world, "turns"};
    turns.there();
    const std::string number(64, 'a'), promised = oself::sha256(std::string(32, '\xaa'));
    const auto comes = [&] {
        auto lines = two.by_hand(turns);
        expect(lines->say({{"for", "pair"}, {"promised", promised}}) && lines->object(5s).has_value());
        return lines;
    };
    const auto says = [&](oferry::Lines& lines, bool adds, bool joins) {
        expect(lines.say({{"number", number}, {"adds", adds}, {"joins", joins}, {"for", 5}, {"called", "turns"}}));
        return lines.object(1s).has_value();
    };
    auto first = comes();
    expect(says(*first, false, true));
    const auto shown = one_at(two.here, kAnybody);
    expect(fatal((shown && shown->stays == Stays::one)));
    expect(two.here->agrees(turns.is.name(), Stays::one, Paired::cards(two.study, two.person, true)));
    // The same words again are no other: a path may be lost.
    auto again = comes();
    expect(says(*again, false, true) && one_at(two.here, kAnybody).has_value());
    auto turned = comes();
    expect(!says(*turned, true, false)) << "it would have this one join it now";
    expect(two.here->others().empty());
    static_cast<void>(first->say({{"agrees", true}, {"stays", two.study.is.name()}, {"cards", Paired::cards(turns, two.other, true)}}));
    expect(!one_at(two.here, kCards, 500ms));

    // Two that agreed to different things agreed to nothing.
    Paired differ;
    differ.pair({.adds = true, .joins = false}, {.adds = true, .joins = false});
    Computer other{differ.world, "other"};
    other.there();
    auto lines = differ.by_hand(other);
    expect(lines->say({{"for", "pair"}, {"promised", promised}}) && lines->object(5s).has_value() && lines->say({{"number", number}, {"adds", false}, {"joins", true}, {"for", 5}, {"called", "other"}}) && lines->object(5s).has_value());
    expect(one_at(differ.here, kAnybody).has_value() && differ.here->agrees(other.is.name(), Stays::one, Paired::cards(differ.study, differ.person, true)));
    expect(lines->say({{"agrees", true}, {"stays", other.is.name()}, {"cards", Paired::cards(other, differ.other, false)}}));
    expect(eventually([&] { return differ.here->others().empty(); }));
}};

// Nothing that somebody says ends more than the path it is said over.
UTest Pairing__NonsenseEndsOnlyItself{"Pairing.NonsenseEndsOnlyItself", clause{"OFERRY-PAIRING"}, clause{"OFERRY-STRANGERS"}, [] {
    Paired two;
    two.pair({.adds = true, .joins = false}, {.adds = true, .joins = true});
    const std::string number(64, 'a'), promised = oself::sha256(std::string(32, '\xaa'));
    std::vector<std::unique_ptr<Computer>> all;
    for (const auto& nonsense : {Json{{"agrees", "x"}}, Json{{"agrees", 1}, {"stays", 7}, {"cards", Json::array()}}, Json{{"agrees", true}, {"stays", nullptr}, {"cards", 5}}}) {
        all.push_back(std::make_unique<Computer>(two.world, std::format("nonsense {}", all.size())));
        all.back()->there();
        auto lines = two.by_hand(*all.back());
        expect(lines->say({{"for", "pair"}, {"promised", promised}}) && lines->object(5s).has_value() && lines->say({{"number", number}, {"adds", "yes"}, {"joins", 1}, {"for", "x"}, {"called", 5}}) && lines->object(5s).has_value());
        expect(lines->say(nonsense));
        static_cast<void>(lines->line(1s));
    }
    // And whoever is come to, and answers so.
    auto odd = oferry::Door::open("127.0.0.1:0", [&](oferry::Way way) {
        oferry::Proof proof{all[0]->is.name(), [&] { return all[0]->card(all[0]->is.name()); }, [&](oself::Statement s) { return all[0]->sign(all[0]->is.name(), std::move(s)); }};
        auto path = answer_path(std::move(way), proof, now_ms(), 5s);
        if (!path) return;
        oferry::Lines lines{std::move(*path)};
        for (const auto& answer : {Json{{"ok", 1}}, Json{{"no", 7}, {"now", "x"}}, Json{{"took", "x"}, {"no", Json::array()}}})
            if (lines.object(1s)) static_cast<void>(lines.say(answer));
    });
    expect(fatal(odd.has_value()));
    two.study.ferry->meets(std::format("127.0.0.1:{}", (*odd)->port()));
    std::this_thread::sleep_for(300ms);
    two.pair({.adds = true, .joins = false}, {.adds = true, .joins = true});
    two.laptop.ferry->meets(two.at_study());
    expect(one_at(two.here, kAnybody).has_value()) << "it goes on";
}};

// Whoever takes this one in may say so the moment both agreed.
UTest Pairing__TakenInAtOnce{"Pairing.TakenInAtOnce", clause{"OFERRY-PAIRING"}, [] {
    Paired two;
    two.pair({.called = "study", .adds = true, .joins = true}, {.adds = true, .joins = true});
    Computer quick{two.world, "quick"};
    quick.there();
    auto lines = two.by_hand(quick);
    expect(lines->say({{"for", "pair"}, {"promised", oself::sha256(std::string(32, '\xaa'))}}) && lines->object(5s).has_value());
    expect(lines->say({{"number", std::string(64, 'a')}, {"adds", true}, {"joins", false}, {"for", 5}, {"called", "quick"}}) && lines->object(5s).has_value());
    expect(lines->say({{"agrees", true}, {"stays", quick.is.name()}, {"cards", Paired::cards(quick, two.person, true)}}));
    expect(fatal(one_at(two.here, [](const auto& o) { return o.there; }).has_value()));
    expect(two.here->agrees(quick.is.name(), Stays::other, Paired::cards(two.study, two.other, false)));
    expect(lines->object(5s).has_value() && lines->say({{"added", true}}));
    expect(one_at(two.here, kCards, 2s).has_value());
}};

// An address that a person gave is gone to until something is settled there: the other begins later, and a path is lost.
UTest Pairing__AnAddressIsGoneToAgain{"Pairing.AnAddressIsGoneToAgain", clause{"OFERRY-PAIRING"}, [] {
    Cable  cable;
    Paired two;
    two.study_door = *oferry::Door::open("127.0.0.1:0", [&](oferry::Way way) { two.study.ferry->came(std::make_unique<Through>(std::move(way), cable)); });
    const auto pairs = [](Computer& of, bool joins) { return std::make_shared<Pairing>(Pairing::Is{.node = of.is.name(), .called = {}, .adds = true, .joins = joins}); };
    two.there = pairs(two.laptop, true), two.laptop.ferry->pairs(two.there);
    two.laptop.ferry->meets(two.at_study(), true);
    std::this_thread::sleep_for(300ms);
    expect(two.there->others().empty());
    two.here = pairs(two.study, false), two.study.ferry->pairs(two.here);
    const auto a = one_at(two.here, kAnybody), b = one_at(two.there, kAnybody);
    expect(fatal((a && b)));
    // The person of one said yes; then every path is lost, before the other did.
    const auto study = two.study.is.name(), laptop = two.laptop.is.name();
    expect(two.here->agrees(laptop, Stays::one, Paired::cards(two.study, two.person, true)));
    expect(one_at(two.there, [](const auto& o) { return o.there; }).has_value());
    cable.lost();
    expect(two.there->agrees(study, Stays::other, Paired::cards(two.laptop, two.other, false)));
    expect(one_at(two.here, kCards).has_value());
    two.here->added(laptop);
    expect(one_at(two.there, kCards).has_value());

    // And no more once it is over with whoever is there.
    Paired no;
    no.pair({.adds = true, .joins = false}, {.adds = true, .joins = true});
    no.laptop.ferry->meets(no.at_study(), true);
    expect(fatal((one_at(no.here, kAnybody) && one_at(no.there, kAnybody))));
    no.here->refuses(no.laptop.is.name());
    std::this_thread::sleep_for(1500ms);
    expect(no.here->others().empty());
    no.laptop.ferry->pairs(nullptr);
}};

// Somebody who says yes when the other has given up says it to nobody.
UTest Pairing__AYesThatComesLateIsNone{"Pairing.AYesThatComesLateIsNone", clause{"OFERRY-PAIRING"}, [] {
    Paired two;
    two.pair({.adds = true, .joins = false}, {.adds = true, .joins = true}, {}, 1500ms);
    two.laptop.ferry->meets(two.at_study());
    expect(fatal((one_at(two.here, kAnybody) && one_at(two.there, kAnybody))));
    expect(two.here->agrees(two.laptop.is.name(), Stays::one, Paired::cards(two.study, two.person, true)) && one_at(two.there, [](const auto& o) { return o.there; }).has_value());
    expect(eventually([&] { return two.here->over() && two.there->over(); }));
    expect(!two.there->agrees(two.study.is.name(), Stays::other, Paired::cards(two.laptop, two.other, false)));
    expect(!one_at(two.here, kCards, 300ms) && !one_at(two.there, kCards, 100ms));
    // Both said it in time: then it goes on to its end, also where that is a little later.
    Paired late;
    late.pair({.adds = true, .joins = false}, {.adds = true, .joins = true}, {}, 1500ms);
    late.laptop.ferry->meets(late.at_study());
    expect(fatal((one_at(late.here, kAnybody) && one_at(late.there, kAnybody))));
    expect(late.here->agrees(late.laptop.is.name(), Stays::one, Paired::cards(late.study, late.person, true)) && late.there->agrees(late.study.is.name(), Stays::other, Paired::cards(late.laptop, late.other, false)));
    expect(one_at(late.here, kCards).has_value());
    std::this_thread::sleep_for(1600ms);
    expect(!late.here->over() && !late.there->over());
    late.here->added(late.laptop.is.name());
    expect(one_at(late.there, kCards).has_value());
}};

// An address that a person gave is not in the card of whoever listens there. It is known from then on, also after a start.
UTest Pairing__WhereTheOtherWasFoundIsKept{"Pairing.WhereTheOtherWasFoundIsKept", clause{"OFERRY-PAIRING"}, clause{"OFERRY-CONTACTS"}, [] {
    Paired two;
    two.world.separate("laptop", "study"), two.world.separate("study", "laptop");    // by any way but the one that was given
    two.pair({.called = "study", .adds = true, .joins = false}, {.called = "laptop", .adds = true, .joins = true});
    two.laptop.ferry->meets(two.at_study());
    const auto a = one_at(two.here, kAnybody), b = one_at(two.there, kAnybody);
    expect(fatal((a && b)));
    expect(two.here->agrees(two.laptop.is.name(), Stays::one, Paired::cards(two.study, two.person, true)));
    expect(two.there->agrees(two.study.is.name(), Stays::other, Paired::cards(two.laptop, two.other, false)));
    expect(fatal((one_at(two.here, kBoth) && one_at(two.there, kBoth))));
    two.here->added(two.laptop.is.name());
    expect(two.laptop.ferry->open(two.study.is.name(), openferry::For::letters).has_value());
    expect(eventually([&] { return two.laptop.ferry->contacts().where(two.study.is.name()) == two.at_study(); }));
    two.laptop.in_domain = {two.study.is.name(), two.laptop.is.name()};
    two.laptop_door.reset(), two.laptop.away(), two.laptop.there();
    expect(std::ranges::contains(two.laptop.ferry->nearby(), two.study.is.name())) << "one of its own that it can go to, where it is come to by nobody";
    expect(two.laptop.ferry->open(two.study.is.name(), openferry::For::letters).has_value());

    // Whoever was not agreed to is not looked for there.
    Paired no;
    no.world.separate("laptop", "study");
    no.pair({.adds = true, .joins = true}, {.adds = true, .joins = true});
    no.laptop.ferry->meets(no.at_study());
    expect(one_at(no.there, kAnybody).has_value());
    no.there->end();
    expect(eventually([&] { return !no.laptop.ferry->open(no.study.is.name(), openferry::For::letters).has_value(); }));
    expect(no.laptop.ferry->contacts().where(no.study.is.name()).empty());
}};

UTest Pairing__AnyOneOfItsWaysWillDo{"Pairing.AnyOneOfItsWaysWillDo", clause{"OFERRY-PAIRING"}, [] {
    // The path is lost while the persons compare; over the next one it is the same number that was promised, and so the same digits.
    Paired two;
    two.pair({.adds = true, .joins = true}, {.adds = true, .joins = true});
    two.laptop_door = *oferry::Door::open("127.0.0.1:0", [&](oferry::Way way) { two.laptop.ferry->came(std::move(way)); });
    two.study.ferry->meets(two.at_laptop());
    const auto first = one_at(two.here, kAnybody);
    expect(fatal(first.has_value()));
    two.laptop.ferry->pairs(nullptr);    // and all that it knew is gone there: another number is not what it promised
    two.laptop.ferry->pairs(std::make_shared<Pairing>(Pairing::Is{.node = two.laptop.is.name(), .called = {}, .adds = true, .joins = true}));
    std::this_thread::sleep_for(500ms);
    two.study.ferry->meets(two.at_laptop());
    std::this_thread::sleep_for(500ms);
    const auto after = two.here->others();
    expect(eq(after.size(), 1uz) && eq(after.front().digits, first->digits));

    // A line that a person carried: nothing is compared, and it is good for one. Each person is asked all the same.
    Paired by_line;
    const auto line = oferry::new_line(by_line.study.is.name(), {by_line.at_study()}, now_ms());
    const auto read = oferry::read_line(oferry::text_of(line), now_ms());
    expect(fatal(read.has_value()));
    expect(eq(read->secret, line.secret) && read->at == line.at);
    by_line.pair({.called = "study", .adds = true, .joins = true}, {.called = "laptop", .adds = true, .joins = true}, line);
    by_line.laptop.ferry->meets(line.at.front());
    const auto a = one_at(by_line.here, kAnybody), b = one_at(by_line.there, kAnybody);
    expect(fatal((a && b)));
    expect(a->digits.empty() && b->digits.empty() && a->lined && b->lined && !a->here && !b->here && a->called == "laptop");
    Computer third{by_line.world, "third"};
    third.there();
    const auto thirds = std::make_shared<Pairing>(Pairing::Is{.node = third.is.name(), .called = "third", .adds = true, .joins = true}, std::nullopt, line);
    third.ferry->pairs(thirds), third.ferry->meets(line.at.front());
    std::this_thread::sleep_for(500ms);
    expect(thirds->others().empty() && by_line.here->others().size() == 1);
}};

// Somebody who is at the address of each, and shows each a name of its own: the digits are not the same, and it is held to the number it
// promised before it knew.
UTest Pairing__WhoeverIsInBetweenIsSeen{"Pairing.WhoeverIsInBetweenIsSeen", clause{"OFERRY-PAIRING"}, clause{"OFERRY-STRANGERS"}, [] {
    Paired   two;
    Computer between{two.world, "between"};
    between.there();
    two.pair({.called = "study", .adds = true, .joins = true}, {.called = "laptop", .adds = true, .joins = true});
    const auto to_study = std::make_shared<Pairing>(Pairing::Is{.node = between.is.name(), .called = "laptop", .adds = true, .joins = true});
    between.ferry->pairs(to_study);
    between.ferry->meets(two.at_study()), between.ferry->meets(two.at_laptop());
    const auto a = one_at(two.here, kAnybody), b = one_at(two.there, kAnybody);
    expect(fatal((a && b)));
    expect(a->digits != b->digits) << "but once in a million";
    // Its cards are its own: those of another it cannot give.
    expect(two.here->agrees(between.is.name(), a->stays, Paired::cards(two.study, two.person, a->stays == Stays::one)));
    expect(to_study->agrees(two.study.is.name(), a->stays == Stays::one ? Stays::other : Stays::one, Paired::cards(two.laptop, two.other, a->stays == Stays::other)));
    expect(!one_at(two.here, [](const auto& o) { return o.there; }, 500ms));
    two.here->refuses(between.is.name());
    expect(two.here->others().empty());

    // By hand: a number that was not promised, a promise that is none, too many of them, and what is said out of turn.
    Paired strangers;
    strangers.pair({.adds = true, .joins = true}, {.adds = true, .joins = true});
    std::vector<std::unique_ptr<Computer>> all;
    const auto says = [&](Computer& who, const std::string& promised, const std::string& number) -> std::pair<std::string, bool> {
        oferry::Proof proof{who.is.name(), [&] { return who.card(who.is.name()); }, [&](oself::Statement s) { return who.sign(who.is.name(), std::move(s)); }};
        auto          way  = oferry::tcp()->reach(strangers.at_study(), 5s, {});
        auto          path = open_path(std::move(*way), proof, [](const auto&) { return true; }, now_ms(), 5s);
        oferry::Lines lines{std::move(*path)};
        static_cast<void>(lines.say({{"for", "pair"}, {"promised", promised}}));
        const auto answer = lines.object(5s);
        if (!answer || !answer->value("ok", false)) return {answer ? answer->value("no", std::string{}) : std::string{}, false};
        static_cast<void>(lines.say({{"number", number}, {"adds", 1}, {"joins", "yes"}, {"for", -5}, {"called", std::string(1000, 'x')}}));
        return {"ok", lines.object(1s).has_value()};
    };
    const std::string number(64, 'a'), wrong(64, 'b'), promised = oself::sha256(std::string(32, '\xaa'));
    for (const auto* name : {"one", "two", "three", "four"}) all.push_back(std::make_unique<Computer>(two.world, name)), all.back()->there();
    expect(eq(says(*all[0], promised, wrong), std::pair{std::string{"ok"}, false}));
    expect(strangers.here->others().empty());
    expect(eq(says(*all[0], promised, number), std::pair{std::string{"ok"}, true}));
    expect(eq(says(*all[0], oself::sha256("another"), number).first, std::string{"unknown"})) << "it is held to its first promise";
    expect(eq(says(*all[1], "nonsense", number).first, std::string{"unknown"}));
    expect(eq(says(*all[2], promised, number).second, true));
    expect(eq(says(*all[3], promised, number).first, std::string{"full"})) << "three others at most";
    for (const auto& one : strangers.here->others()) expect(one.called.size() <= 64 && one.stays == Stays::neither);
    strangers.here->end();
    expect(eq(says(*all[2], promised, number).first, std::string{"unknown"}));
}};

UTest Pairing__ItIsOverInItsTime{"Pairing.ItIsOverInItsTime", clause{"OFERRY-PAIRING"}, [] {
    Paired two;
    two.pair({.adds = true, .joins = false}, {.adds = true, .joins = false}, {}, 700ms);
    two.laptop.ferry->meets(two.at_study());
    const auto a = one_at(two.here, kAnybody);
    expect((a && a->stays == Stays::neither)) << "each of the two has others";
    expect(!two.here->over());
    std::this_thread::sleep_for(800ms);
    expect(two.here->over() && two.there->over());
    // One that is begun as soon as the one before is ended goes the same way. A node ends while it pairs, and is not waited for.
    two.pair({.adds = true, .joins = true}, {.adds = true, .joins = true});
    two.laptop.ferry->meets(two.at_study());
    expect(one_at(two.here, kAnybody).has_value());
    two.pair({.adds = true, .joins = true}, {.adds = true, .joins = true});
    two.laptop.ferry->meets(two.at_study());
    expect(one_at(two.here, kAnybody).has_value());
    const auto began = std::chrono::steady_clock::now();
    two.laptop_door.reset(), two.laptop.away();
    expect(std::chrono::steady_clock::now() - began < 3s);
}};

// How it grows: 10,000 nodes, each of whom takes part in a few works. Whom one knows comes of that alone.
UTest Contacts__ANetworkGrowsByWorkTogether{"Contacts.ANetworkGrowsByWorkTogether", clause{"OFERRY-CONTACTS"}, [] {
    constexpr int kNodes = 10'000, kWorks = 12'000, kMost = 100;
    std::mt19937 random{20261227};
    const auto name = [](int i) { return std::format("{:05}", i); };
    std::vector<std::map<int, int>> knows(kNodes);    // whom, and since when nothing passed
    std::vector<std::vector<int>>   works;
    int day = 0;
    const auto forget = [&](int at) {
        std::vector<oferry::Silence> all;
        for (const auto& [who, last] : knows[static_cast<std::size_t>(at)]) all.push_back({name(who), std::int64_t{day - last} * kDay, false});
        for (const auto& gone : oferry::forgets(all, kMost)) knows[static_cast<std::size_t>(at)].erase(std::stoi(gone));
    };
    for (int w = 0; w < kWorks; ++w) {
        day = w * 60 / kWorks;
        // Most are near one another: three to eight of a neighbourhood, and now and then one from anywhere.
        const int  middle = static_cast<int>(random() % kNodes), many = 3 + static_cast<int>(random() % 6);
        std::vector<int> in;
        for (int i = 0; i < many; ++i) in.push_back(random() % 8 == 0 ? static_cast<int>(random() % kNodes) : (middle + static_cast<int>(random() % 200)) % kNodes);
        for (const int a : in)
            for (const int b : in)
                if (a != b) knows[static_cast<std::size_t>(a)][b] = day;
        for (const int a : in) forget(a);
        works.push_back(std::move(in));
    }
    std::size_t most = 0, all = 0;
    for (const auto& one : knows) most = std::max(most, one.size()), all += one.size();
    expect(le(most, static_cast<std::size_t>(kMost)));
    // Whether `from` finds `to` as `ask` does: whoever it knows, and whom they know. A node that is off answers nobody.
    std::vector<bool> off(kNodes);
    const auto finds = [&](int from, int to) {
        const auto& own = knows[static_cast<std::size_t>(from)];
        if (own.contains(to)) return true;
        for (const auto& [by, _] : own) {
            if (off[static_cast<std::size_t>(by)]) continue;
            const auto& theirs = knows[static_cast<std::size_t>(by)];
            if (theirs.contains(to)) return true;
            for (const auto& [further, _2] : theirs)
                if (!off[static_cast<std::size_t>(further)] && knows[static_cast<std::size_t>(further)].contains(to)) return true;
        }
        return false;
    };
    // Those who have worked with one another, before and after a tenth of all nodes is gone.
    const auto share = [&](bool only_there) {
        int found = 0, asked = 0;
        for (int i = 0; i < 3000; ++i) {
            const auto& in = works[works.size() - 1 - random() % (works.size() / 2)];
            const int a = in[random() % in.size()], b = in[random() % in.size()];
            if (a == b || (only_there && (off[static_cast<std::size_t>(a)] || off[static_cast<std::size_t>(b)]))) continue;
            ++asked;
            found += finds(a, b);
        }
        return static_cast<double>(found) / asked;
    };
    const double before = share(true);
    for (int i = 0; i < kNodes / 10; ++i) off[random() % kNodes] = true;
    const double after = share(true);
    expect(before > 0.999 && after > 0.999) << before << " " << after << "; a node knows " << all / kNodes << ", " << most << " at most";
}};

namespace {

using oferry::testing::Filter;
using oferry::testing::Mapping;
using Router = oferry::testing::Router;

oferry::Endpoint on_the_network(std::string_view text) { return *oferry::Endpoint::parse(text); }
std::shared_ptr<Router> home(std::string_view outside, Mapping mapping, Filter filter) {
    return std::make_shared<Router>(net::address::parse(outside).value(), mapping, filter);
}
std::shared_ptr<Router> firewall() { return std::make_shared<Router>(std::nullopt, Mapping::same, Filter::port); }

// Two nodes of one owner, each in its home, and a third that both reach, which relays and says where they are seen. Neither of the two comes to
// the other by an address.
struct Homes {
    World                world;
    oferry::testing::Net network;
    Computer             a { world, "a" }, b { world, "b" }, office { world, "office" };

    // Without `both`, the second has no datagrams; without routers at all, none of the two have them yet.
    Homes(std::shared_ptr<Router> one, std::shared_ptr<Router> other, oferry::testing::Weather weather = {}, bool both = true, bool six = false) : network(weather) {
        office.relay = true;
        a.in_domain  = {b.is.name()};
        b.in_domain  = {a.is.name()};
        b.inboxes    = {office.is.name()};
        if (one) office.datagrams = {&network, on_the_network(six ? "[2001:db8::1]:7411" : "203.0.113.1:7411"), {}, true};
        if (one) a.datagrams = {&network, on_the_network(six ? "[2001:db8:1::2]:7411" : "10.0.0.2:7411"), one, false};
        if (one && both) b.datagrams = {&network, on_the_network(six ? "[2001:db8:2::2]:7411" : "10.0.1.2:7411"), std::move(other), false};
        a.there(), b.there(), office.there();
        a.meets(office, false), a.meets(b), b.meets(office, false);
        world.separate("a", "b"), world.separate("b", "a"), world.separate("office", "a"), world.separate("office", "b");
        b.ferry->changed();
        expect(fatal(eventually([&] { return b.ferry->stands().inboxes.size() == 1; })));
    }
    // How `from` reaches `to` now; nothing: it has no path there.
    static std::optional<oferry::Ferry::Reached> reaches(Computer& from, Computer& to) {
        const auto all = from.ferry->stands().reaches;
        const auto it  = all.find(to.is.name());
        return it == all.end() ? std::nullopt : std::optional{it->second};
    }
    bool directly() {
        const auto there = reaches(a, b), back = reaches(b, a);
        return there && back && there->by == oferry::Ferry::By::datagrams && back->by == oferry::Ferry::By::datagrams;
    }
};

// A bus path over which lines are typed, each heard before the next: what came is what was said, once and in turn.
struct Typing {
    oferry::Lines lines;
    int           n { 0 };
    milliseconds  longest { 0 };

    explicit Typing(oferry::Way way) : lines(std::move(way)) {}
    void one(milliseconds most = 20s) {
        const auto from = std::chrono::steady_clock::now();
        expect(fatal(lines.write(std::format("{}\n", n))));
        const auto came = lines.line(most);
        expect(fatal(came.has_value() && *came == std::format("heard {}", n))) << n << came.value_or("nothing");
        longest = std::max(longest, std::chrono::duration_cast<milliseconds>(std::chrono::steady_clock::now() - from));
        ++n;
    }
    void some(int many) {
        for (int i = 0; i < many; ++i) one();
    }
    void until(const std::function<bool()>& is, milliseconds most = 20s) {
        for (const auto by = std::chrono::steady_clock::now() + most; !is() && std::chrono::steady_clock::now() < by; std::this_thread::sleep_for(5ms)) one();
        expect(fatal(is()));
    }
};

Typing bus(Homes& homes) {
    auto way = homes.a.ferry->open(homes.b.is.name(), openferry::For::bus);
    expect(fatal(way.has_value())) << (way ? "" : way.error());
    return Typing{std::move(*way)};
}

// They meet, and what was typed over the relay goes on directly; or it stays relayed, and nothing of it breaks.
void meet(std::shared_ptr<Router> one, std::shared_ptr<Router> other, bool direct, bool six = false) {
    Homes  homes { std::move(one), std::move(other), {}, true, six };
    Typing typed = bus(homes);
    typed.some(5);
    if (direct) typed.until([&] { return homes.directly(); });
    else {
        std::this_thread::sleep_for(openferry::checking + 1s);
        const auto is = Homes::reaches(homes.a, homes.b);
        expect(fatal(is.has_value())) << "the path is there";
        expect(is->by == oferry::Ferry::By::relayed && eq(is->relay, homes.office.is.name()));
    }
    typed.some(50);
}

}  // namespace

UTest Ferry__ARelayedPathGoesOnDirectly{"Ferry.ARelayedPathGoesOnDirectly", clause{"OFERRY-DIRECT"}, [] {
    Homes homes { home("198.51.100.1", Mapping::same, Filter::port), home("198.51.100.2", Mapping::same, Filter::port), {.delay = 5ms, .loss = 0.01} };
    std::string large(3'000'000, 'z');
    for (std::size_t i = 0; i < large.size(); i += 89) large[i] = static_cast<char>(i);
    homes.b.things[oself::sha256(large)] = large;
    homes.b.slow = true;
    const auto paths = homes.office.ferry->stands().paths;
    Typing typed = bus(homes);
    const auto first = Homes::reaches(homes.a, homes.b);
    expect(fatal(first.has_value()));
    expect(first->by == oferry::Ferry::By::relayed && eq(first->relay, homes.office.is.name()));
    // What is under way goes on as the way changes: lines that are typed, and much that is fetched.
    std::jthread fetches {[&] {
        std::string got;
        const auto  done = homes.a.ferry->fetch(homes.b.is.name(), oself::sha256(large), 4'000'000, [&](std::string_view piece) { got += piece; return true; });
        expect(done.has_value() && got == large) << (done ? "" : done.error());
    }};
    typed.until([&] { return homes.directly(); });
    typed.some(100);
    fetches.join();
    // The relay sees what went over it end, and is needed no more.
    expect(eventually([&] { return homes.office.ferry->stands().paths <= paths + 1; })) << homes.office.ferry->stands().paths << paths;
    homes.office.away();
    typed.some(100);
    expect(typed.longest < 2s) << typed.longest.count();
    const auto now = Homes::reaches(homes.a, homes.b);
    expect(fatal(now.has_value()));
    expect(now->by == oferry::Ferry::By::datagrams && now->round >= 5ms && now->relay.empty());
    // A path that is opened from now on takes the direct way.
    Typing again = bus(homes);
    again.some(20);
}};

UTest Ferry__HomesThatTranslateAlikeMeet{"Ferry.HomesThatTranslateAlikeMeet", clause{"OFERRY-DIRECT"}, [] {
    meet(home("198.51.100.1", Mapping::same, Filter::any), home("198.51.100.2", Mapping::same, Filter::any), true);
    meet(home("198.51.100.1", Mapping::same, Filter::address), home("198.51.100.2", Mapping::same, Filter::address), true);
    meet(home("198.51.100.1", Mapping::same, Filter::port), home("198.51.100.2", Mapping::same, Filter::port), true);
}};

// One that gives each it sends to another port is met by what the other's router lets in from any port of an address it sent to.
UTest Ferry__ASymmetricRouterOnOneSideIsPassed{"Ferry.ASymmetricRouterOnOneSideIsPassed", clause{"OFERRY-DIRECT"}, [] {
    meet(home("198.51.100.1", Mapping::each, Filter::port), home("198.51.100.2", Mapping::same, Filter::address), true);
    meet(home("198.51.100.1", Mapping::same, Filter::address), home("198.51.100.2", Mapping::each, Filter::port), true);
}};

// Where both do, or one does and the other lets in only from the port it sent to, nobody can know where the other is seen.
UTest Ferry__WhatCannotMeetStaysRelayed{"Ferry.WhatCannotMeetStaysRelayed", clause{"OFERRY-DIRECT"}, [] {
    // Each waits for the checks to be over; the two do so at once.
    const std::jthread both {[] { meet(home("198.51.100.1", Mapping::each, Filter::port), home("198.51.100.2", Mapping::each, Filter::port), false); }};
    meet(home("198.51.100.1", Mapping::each, Filter::port), home("198.51.100.2", Mapping::same, Filter::port), false);
}};

UTest Ferry__ByIpv6ThroughFirewalls{"Ferry.ByIpv6ThroughFirewalls", clause{"OFERRY-DIRECT"}, [] { meet(firewall(), firewall(), true, true); }};

// A router forgets what it had: both routers refuse what was under way, and the two find one another again through the relay.
UTest Ferry__ARouterThatForgetsIsPassedAgain{"Ferry.ARouterThatForgetsIsPassedAgain", clause{"OFERRY-DIRECT"}, [] {
    auto  one = home("198.51.100.1", Mapping::same, Filter::port);
    Homes homes { one, home("198.51.100.2", Mapping::same, Filter::port) };
    Typing typed = bus(homes);
    typed.until([&] { return homes.directly(); });
    one->rebinds();
    typed.one(25s);
    typed.some(20);
    expect(homes.directly());
}};

// The same over the datagrams of this system, on this computer: they are seen at a loopback address, and meet there.
UTest Ferry__OverTheSystemsDatagramsTheyMeet{"Ferry.OverTheSystemsDatagramsTheyMeet", clause{"OFERRY-DIRECT"}, [] {
    Homes homes { nullptr, nullptr, {}, false };    // without those of the tests' network
    for (auto* one : {&homes.a, &homes.b, &homes.office}) {
        auto sockets = oferry::udp({.port = 0});    // as the README has it, of a node's own port
        expect(fatal(sockets.has_value())) << (sockets ? "" : sockets.error());
        if (one == &homes.office) {
            const std::scoped_lock held{homes.world.lock};
            homes.world.answering["office"] = {net::address::loopback_v4(), (*sockets)->here().port};
        }
        one->ferry->datagrams(std::move(*sockets), one == &homes.office);
    }
    Typing typed = bus(homes);
    typed.until([&] { return homes.directly(); });
    typed.some(20);
}};

UTest Ferry__WithoutDatagramsOrLeaveItIsAsBefore{"Ferry.WithoutDatagramsOrLeaveItIsAsBefore", clause{"OFERRY-DIRECT"}, clause{"OFERRY-RELAY"}, [] {
    for (const bool has : {false, true}) {
        Homes homes { home("198.51.100.1", Mapping::same, Filter::port), home("198.51.100.2", Mapping::same, Filter::port), {}, has };
        // The second: it has them, and does not show the other where it is.
        if (has) {
            const std::scoped_lock held{homes.b.lock};
            homes.b.in_domain.clear();
        }
        Typing typed = bus(homes);
        typed.some(5);
        std::this_thread::sleep_for(1s);
        const auto is = Homes::reaches(homes.a, homes.b);
        expect(fatal(is.has_value()));
        expect(is->by == oferry::Ferry::By::relayed);
        typed.some(20);
    }
}};

// Somebody who proves nothing and opens streams without end, with one byte on each, keeps nobody else from coming.
UTest Ferry__StreamsThatSayNothingLeaveRoom{"Ferry.StreamsThatSayNothingLeaveRoom", clause{"OFERRY-STRANGERS"}, [] {
    Homes homes { home("198.51.100.1", Mapping::same, Filter::port), home("198.51.100.2", Mapping::same, Filter::port) };
    class Place final : public oferry::Udp {
    public:
        explicit Place(std::unique_ptr<oferry::testing::Net::Place> of) : of_(std::move(of)) {}
        oferry::Endpoint here() const override { return of_->here(); }
        void send(const oferry::Endpoint& to, std::span<const std::byte> bytes) override { of_->send(to, bytes); }
        std::optional<std::size_t> receive(std::span<std::byte> into, oferry::Endpoint& from, std::chrono::nanoseconds most) override { return of_->receive(into, from, most); }
        void wake() override { of_->wake(); }
    private:
        std::unique_ptr<oferry::testing::Net::Place> of_;
    };
    oferry::Quic stranger {std::make_unique<Place>(homes.network.at(on_the_network("203.0.113.66:1"))), {}};
    const auto   on = stranger.connect(on_the_network("203.0.113.1:7411"), 10s);
    expect(fatal(on.has_value())) << (on ? "" : on.error());
    std::vector<oferry::Way> all;
    for (int i = 0; i < 250; ++i)
        if (auto way = stranger.open(*on, 1s)) static_cast<void>((*way)->write(std::string_view{"\0", 1})), all.push_back(std::move(*way));
    std::this_thread::sleep_for(300ms);
    const auto from = std::chrono::steady_clock::now();
    Typing     typed = bus(homes);    // both come to that office to meet
    typed.some(5);
    expect(std::chrono::steady_clock::now() - from < 3s);
}};

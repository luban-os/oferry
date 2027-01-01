// oferry against openferry: its vectors, and what is said on a path, in a letter and on a link.
import std;
import luban.oferry;
import luban.oferry.path;
import luban.oferry.quic;
import luban.oferry.stun;
import openferry.conformance;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace oferry = luban::oferry;
namespace oself  = luban::oself;
using oferry::milliseconds;
using namespace std::chrono_literals;

namespace {

class Oferry final : public openferry::conformance::Implementation {
public:
    template <class T>
    using Result = openferry::conformance::Result<T>;
    using Names  = openferry::conformance::Names;

    Result<std::string> letter(std::string_view line, std::int64_t now) override {
        return oferry::read_letter(line, now).transform([](const auto& is) { return is.to; });
    }
    Result<openferry::conformance::Reach> card(std::string_view body, std::int64_t now) override {
        return oferry::read_reach(oself::read_object(body), now).transform([](const auto& is) {
            openferry::conformance::Reach out {.key = is.key, .inbox = is.inbox, .at = {}};
            for (const auto& at : is.at)
                if (at.by == "tcp") out.at.push_back(at.to);
            return out;
        });
    }
    // The statement is good: only what it says is read here.
    Result<std::string> path(std::string_view line, std::string_view key, std::int64_t now) override {
        const auto is = oself::read_object(line);
        oself::Statement said {.kind = is.value("kind", ""), .from = is.value("from", ""), .when = is.value("when", std::int64_t{0}), .until = oself::number_in(is, "until"), .body = is.at("body")};
        return oferry::proves(said, key, now);
    }
    Names way(const openferry::conformance::Way& of) override { return oferry::way(of.self, of.home, of.inbox, of.own); }
    Names forgets(std::span<const openferry::conformance::Known> known, std::size_t most) override {
        std::vector<oferry::Silence> all;
        for (const auto& one : known) all.push_back({one.name, one.silent, one.keeps});
        return oferry::forgets(all, most);
    }
    std::string says(std::span<const unsigned char, 32> secret, openferry::LinkSaid what, std::span<const unsigned char, 8> random) override { return oferry::says(bytes(secret), what, random); }
    std::optional<openferry::LinkSaid> hears(std::span<const unsigned char, 32> secret, std::string_view datagram) override { return oferry::hears(bytes(secret), datagram); }
    std::optional<std::uint16_t> pairs(std::string_view datagram) override { return oferry::hears_it_pairs(datagram); }
    std::string digits(std::string_view one, std::string_view its, std::string_view other, std::string_view others) override { return oferry::digits(one, its, other, others); }
    std::string by(std::span<const unsigned char, 16> secret, std::string_view opens, std::string_view made) override { return oferry::by_line(secret, opens, made); }
    Result<openferry::conformance::Carried> line(std::string_view text, std::int64_t now) override {
        return oferry::read_line(text, now).transform([](const auto& is) { return openferry::conformance::Carried{is.node, is.at, is.secret, is.until}; });
    }
    openferry::Stays stays(const openferry::Pairs& one, const openferry::Pairs& other) override { return openferry::stays(one, other); }
    openferry::Seat seat(const openferry::Host& at, std::string_view node, std::string_view as) override { return openferry::seat(at, node, as); }
    std::string keys(int which, std::string_view said, std::string_view made) override {
        namespace keys = oferry::datagram_keys;
        keys::Secret shared {};
        std::ranges::copy(made.substr(0, shared.size()), shared.begin());
        if (which == 7) {
            const auto asks = keys::asks(keys::shared(shared, said));
            return {asks.begin(), asks.end()};
        }
        auto secret = which < 2 ? keys::first({reinterpret_cast<const std::uint8_t*>(said.data()), said.size()}, which == 0)
                                : keys::secret(keys::shared(shared, said), which % 2 == 0, which < 4);
        if (which == 6) secret = keys::next(secret);
        const auto out = keys::of(secret);
        return {out.begin(), out.end()};
    }
    std::string token(std::span<const unsigned char, 32> shared, std::span<const unsigned char, 32> hash) override {
        const auto out = oferry::move_token(shared, hash);
        return {out.begin(), out.end()};
    }
    std::string stun(std::string_view datagram, std::string_view from, std::string_view secret) override {
        const auto at = oferry::Endpoint::parse(from);
        return at ? oferry::stun::answer(datagram, *at, secret).value_or("") : std::string{};
    }

private:
    static oself::Bytes32 bytes(std::span<const unsigned char, 32> of) {
        oself::Bytes32 out {};
        std::ranges::copy(of, out.begin());
        return out;
    }
};

oself::Bytes32 seed(std::string_view name) { return *oself::bytes32(oself::sha256(name)); }

constexpr std::int64_t kNow = 1'790'000'000'000, kDay = 86'400'000;

struct Node {
    oself::Signer  key;
    oself::KeyLine line;
    std::string    card;
    oferry::Proof  proof;

    explicit Node(std::string_view name, openself::Subject subject = openself::Subject::node, std::string what = {}, std::string as = {})
        : key(oself::signer(seed(name))), line(*oself::begin(subject, key, oself::hex(seed("next")), kNow)),
          card(oself::write_card(line, {.n = 1, .called = std::string{name}, .answers = {}, .introduce = false, .more = oself::Json::object()}, kNow, std::chrono::days{30}, key)->text()),
          proof(line.name(), [this] { return card; }, [this](oself::Statement s) { return oself::signed_by(std::move(s), key); }, std::move(what), std::move(as)) {}
    const std::string& name() const { return line.name(); }
};

struct Two {
    std::expected<std::unique_ptr<oferry::Path>, oferry::NoPath> one, other;
};
Two between(Node& a, Node& b, std::string_view meant, oferry::Way over_a, oferry::Way over_b, std::int64_t now = kNow) {
    Two out {std::unexpected(oferry::NoPath{}), std::unexpected(oferry::NoPath{})};
    std::jthread answers{[&] { out.other = oferry::answer_path(std::move(over_b), b.proof, now, 5s); }};
    out.one = oferry::open_path(std::move(over_a), a.proof, [&](const oself::Card& is) { return is.name() == meant; }, now, 5s);
    return out;
}

// A way on which something is done to what is written.
class Changes final : public oferry::Stream {
public:
    Changes(oferry::Way of, std::function<void(std::string&)> does) : of_(std::move(of)), does_(std::move(does)) {}
    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override { return of_->read(into, most); }
    bool write(std::string_view bytes) override {
        std::string is{bytes};
        does_(is);
        return of_->write(is);
    }
    void end() override { of_->end(); }

private:
    oferry::Way                       of_;
    std::function<void(std::string&)> does_;
};

std::string all_of(oferry::Stream& from, std::size_t n) {
    std::string       out;
    std::vector<char> piece(1000);
    while (out.size() < n) {
        const auto got = from.read(piece, 5s);
        if (!got || *got == 0) break;
        out.append(piece.data(), *got);
    }
    return out;
}

}  // namespace

UTest Oferry__HoldsTheVectors{"Oferry.HoldsTheVectors", clause{"OFERRY-CONFORMANCE"}, [] {
    Oferry     it;
    const auto report = openferry::conformance::check(it);
    expect(report.ok()) << (report.failed | std::views::join_with('\n') | std::ranges::to<std::string>());
    expect(report.held > 100);
}};

// Whoever came says so beneath what its node signed; the one that is come to says nothing of the kind.
UTest Path__SaysForWhomItCame{"Path.SaysForWhomItCame", clause{"OFERRY-PATH"}, [] {
    Node b{"b"};
    for (const auto* as : {"", "admin", "agent:dev"}) {
        Node a{"a", openself::Subject::node, {}, as};
        auto [x, y] = oferry::two_ends();
        auto [one, other] = between(a, b, b.name(), std::move(x), std::move(y));
        expect(fatal(one.has_value() && other.has_value()));
        expect(eq((*other)->as(), std::string{as}) && (*one)->as().empty());
    }
}};

// One says that it goes on over another stream, and the other never gets that: whoever reads finds the end, and does not wait for ever.
UTest Path__AMoveThatNeverComesIsItsEnd{"Path.AMoveThatNeverComesIsItsEnd", clause{"OFERRY-DIRECT"}, [] {
    Node a{"a"}, b{"b"};
    auto [x, y] = oferry::two_ends();
    auto [one, other] = between(a, b, b.name(), std::move(x), std::move(y));
    expect(fatal(one.has_value() && other.has_value()));
    expect((*one)->write("before") && eq(all_of(**other, 6), std::string{"before"}));
    auto [there, nobody] = oferry::two_ends();
    expect((*one)->course()->moves(std::move(there)));
    std::vector<char>          piece(100);
    std::optional<std::size_t> got;
    const auto                 from = std::chrono::steady_clock::now();
    while (!got && std::chrono::steady_clock::now() - from < 20s) got = (*other)->read(piece, 1s);
    expect(got && eq(*got, 0uz)) << "it is late, and will always be";
}};

UTest Path__IsBetweenTwoThatProvedTheirNames{"Path.IsBetweenTwoThatProvedTheirNames", clause{"OFERRY-PATH"}, [] {
    Node a{"a"}, b{"b"}, c{"c"}, someone{"someone", openself::Subject::agent};
    {
        auto [x, y] = oferry::two_ends();
        auto [one, other] = between(a, b, b.name(), std::move(x), std::move(y));
        expect(fatal(one.has_value() && other.has_value())) << (one ? "" : one.error().why) << (other ? "" : other.error().why);
        expect(eq((*one)->name(), b.name()) && eq((*other)->name(), a.name()));
        // More than one message of Noise holds, both ways at once.
        std::string large;
        for (int i = 0; large.size() < 300'000; ++i) large += std::format("{} ", i);
        std::jthread there{[&] { (*one)->write(large); }}, back{[&] { (*other)->write(large); }};
        std::string  got;
        std::jthread reads{[&] { got = all_of(**one, large.size()); }};
        expect(all_of(**other, large.size()) == large);
        reads.join();
        expect(got == large);
        std::array<char, 8> piece;
        expect(!(*one)->read(piece, 20ms));    // nothing comes: it is late, and has not ended
        (*other)->end();
        expect(eq((*one)->read(piece, 5s).value_or(9), 0uz));
    }
    {   // It is another than the one that was meant: it is not told who wanted it.
        auto [x, y] = oferry::two_ends();
        std::string said;
        auto [one, other] = between(a, b, c.name(), std::make_unique<Changes>(std::move(x), [&](std::string& bytes) { said += bytes; }), std::move(y));
        expect(!one && eq(one.error().why, std::string{"it is another node"}) && !other);
        expect(eq(said.size(), 34uz)) << "the first message, a key that is of nobody";
    }
    {   // One that shows another's card has not its key.
        auto [x, y] = oferry::two_ends();
        c.card = b.card;
        auto [one, other] = between(a, c, b.name(), std::move(x), std::move(y));
        expect(!one) << "the statement is signed by c";
    }
    {   // Only a node is at the end of a path; and nobody has one with itself.
        auto [x, y] = oferry::two_ends();
        expect(!between(a, someone, someone.name(), std::move(x), std::move(y)).one);
        auto [v, w] = oferry::two_ends();
        expect(!between(a, a, a.name(), std::move(v), std::move(w)).one);
    }
}};

// Inside of a path another program of each node proves the name once more: what was said for the one is of no use in the other.
UTest Path__OneInsideOfItIsForItsOwnThing{"Path.OneInsideOfItIsForItsOwnThing", clause{"OFERRY-PATH"}, [] {
    using enum openself::Subject;
    Node a{"a"}, b{"b"}, a_bus{"a", node, "bus"}, b_bus{"b", node, "bus"};
    auto [x, y] = oferry::two_ends();
    auto [one, other] = between(a, b, b.name(), std::move(x), std::move(y));
    expect(fatal(one.has_value() && other.has_value()));
    auto [in, there] = between(a_bus, b_bus, b.name(), std::move(*one), std::move(*other));
    expect(fatal(in.has_value() && there.has_value())) << (in ? "" : in.error().why) << (there ? "" : there.error().why);
    expect(eq((*there)->name(), a.name()) && (*in)->write("hello") && eq(all_of(**there, 5), "hello"));
    for (const bool which : {false, true}) {
        auto [v, w] = oferry::two_ends();
        const auto mixed = which ? between(a, b_bus, b.name(), std::move(v), std::move(w)) : between(a_bus, b, b.name(), std::move(v), std::move(w));
        expect(!mixed.one && !mixed.other) << which;
    }
}};

UTest Path__WhatIsChangedOnItIsNotRead{"Path.WhatIsChangedOnItIsNotRead", clause{"OFERRY-PATH"}, [] {
    // Any byte of what one side writes, in the handshake or after it.
    std::mt19937 random{20261227};
    int          refused = 0;
    for (int round = 0; round < 60; ++round) {
        Node a{"a"}, b{"b"};
        auto [x, y] = oferry::two_ends();
        std::size_t at = random() % 2600, before = 0;
        auto [one, other] = between(a, b, b.name(), std::make_unique<Changes>(std::move(x), [&](std::string& bytes) {
            if (at >= before && at < before + bytes.size()) bytes[at - before] = static_cast<char>(bytes[at - before] ^ (1 << (random() % 8)));
            before += bytes.size();
        }), std::move(y));
        if (!one || !other) { ++refused; continue; }
        const std::string text(2000, 'x');
        static_cast<void>((*one)->write(text));
        (*one)->end();
        const auto got = all_of(**other, text.size());
        expect(got.empty() || got == text) << round << ": what is read is what was written";
    }
    expect(refused > 5 && refused < 60) << refused;
}};

UTest Letters__OnlyItsReceiverOpensOne{"Letters.OnlyItsReceiverOpensOne", clause{"OFERRY-LETTERS"}, [] {
    const Node a{"a"};
    const auto key = oferry::new_seal_key(), other = oferry::new_seal_key();
    const auto sealed = oferry::seal("what a says", a.name(), key.key, kNow + kDay);
    expect(fatal(sealed.has_value()));
    expect(!sealed->bytes.contains("what a says"));
    expect(eq(oferry::open(*sealed, key), std::optional<std::string>{"what a says"}));
    expect(!oferry::open(*sealed, other));
    auto changed = *sealed;
    changed.bytes.back() ^= 1;
    expect(!oferry::open(changed, key));
    const auto read = oferry::read_letter(sealed->line().dump(), kNow);
    expect(read && eq(read->to, a.name()) && eq(read->size, sealed->bytes.size()));
    expect(!oferry::seal(std::string(openferry::largest, 'x'), a.name(), key.key, kNow + kDay)) << "with the seal it is longer than one may be";
}};

UTest Letters__ThoseThatWaitAreKeptInTheirOrder{"Letters.ThoseThatWaitAreKeptInTheirOrder", clause{"OFERRY-LETTERS"}, clause{"OFERRY-STRANGERS"}, [] {
    const auto root = std::filesystem::temp_directory_path() / std::format("oferry-post-{:x}", std::random_device{}());
    const Node a{"a"}, b{"b"};
    const auto key    = oferry::new_seal_key();
    const auto letter = [&](const Node& to, std::string_view text, std::int64_t until = kNow + kDay) { return *oferry::seal(text, to.name(), key.key, until); };
    {
        oferry::Post post{root, 10, 1 << 20};
        for (int i = 0; i < 4; ++i) expect(post.put(letter(a, std::format("a {}", i)), "neighbour", kNow + i) == oferry::Post::Took::anew);
        const auto twice = letter(b, "b");
        expect(post.put(twice, "neighbour", kNow) == oferry::Post::Took::anew && post.put(twice, "another", kNow) == oferry::Post::Took::again);
        // Somebody who brings a thousand has the room that is left, and takes nothing from those who bring few.
        int full = 0;
        for (int i = 0; i < 1000; ++i) full += post.put(letter(b, std::format("more {}", i)), "loud", kNow) == oferry::Post::Took::full;
        expect(eq(post.size(), 10uz) && eq(full, 995) && eq(post.to(a.name(), 64, kNow).size(), 4uz));
    }
    {   // As it lies on the disk.
        std::ofstream{root / a.name() / "half.new"} << "{\"v\":";
        oferry::Post post{root, 10, 1 << 20};
        const auto   kept = post.to(a.name(), 64, kNow);
        expect(fatal(eq(kept.size(), 4uz)));
        for (int i = 0; i < 4; ++i) expect(eq(oferry::open(kept[static_cast<std::size_t>(i)], key).value_or(""), std::format("a {}", i)));
        for (const auto& one : kept) post.drop(a.name(), one.digest());
        expect(post.to(a.name(), 64, kNow).empty() && !std::filesystem::exists(root / a.name()));
        expect(eq(post.forget_old(kNow + 2 * kDay).size(), 6uz) && eq(post.size(), 0uz));
    }
    std::filesystem::remove_all(root);
}};

UTest Contacts__AreBoundedAndForgotten{"Contacts.AreBoundedAndForgotten", clause{"OFERRY-CONTACTS"}, clause{"OFERRY-STRANGERS"}, [] {
    const auto root = std::filesystem::temp_directory_path() / std::format("oferry-contacts-{:x}", std::random_device{}());
    const Node friend_{"friend"}, own{"own"}, silent{"silent"};
    {
        oferry::Contacts contacts{root, 20, 5};
        for (const auto* one : {&friend_, &own, &silent}) expect(contacts.take(one->card, kNow).has_value());
        contacts.keep(own.name(), true);
        // One neighbour gives a hundred cards nobody asked for.
        for (int i = 0; i < 100; ++i) static_cast<void>(contacts.take(Node{std::format("given {}", i)}.card, kNow, "a neighbour"));
        expect(eq(contacts.size(), 8uz) && contacts.find(friend_.name()) && contacts.find(silent.name()));
        // That one of them said something makes no more room for theirs; that something went to one does.
        const Node one{"given 0"}, more{"one more"};
        contacts.passed(one.name(), false);
        static_cast<void>(contacts.take(more.card, kNow, "a neighbour"));
        expect(eq(contacts.size(), 8uz) && !contacts.find(more.name()));
        contacts.passed(one.name());
        static_cast<void>(contacts.take(more.card, kNow, "a neighbour"));
        expect(eq(contacts.size(), 9uz) && contacts.find(more.name()) && contacts.find(one.name()));
        // A hundred that one met oneself: those that were silent longest go, and not one of one's own.
        expect(contacts.lived(std::chrono::days{1}).empty());
        contacts.passed(friend_.name());
        for (int i = 0; i < 19; ++i) expect(contacts.take(Node{std::format("met {}", i)}.card, kNow).has_value());
        expect(eq(contacts.size(), 20uz) && contacts.find(own.name()) && !contacts.find(silent.name()));
        // Those there is something to do with are kept however long they are silent, and no longer than that.
        contacts.keep_only({own.name(), friend_.name()});
        for (int i = 0; i < 40; ++i) static_cast<void>(contacts.lived(std::chrono::hours{1})), static_cast<void>(contacts.take(Node{std::format("later {}", i)}.card, kNow));
        expect(eq(contacts.size(), 20uz) && contacts.find(friend_.name()));
        contacts.keep_only({own.name()});
    }
    {   // The node was away for a year: nothing was forgotten in that time.
        oferry::Contacts contacts{root, 100, 5};
        expect(contacts.find(friend_.name()) && contacts.find(own.name()));
        static_cast<void>(contacts.lived(std::chrono::days{60}));
        contacts.passed(friend_.name());
        static_cast<void>(contacts.lived(std::chrono::days{60}));
        expect(eq(contacts.size(), 2uz) && contacts.find(friend_.name()) && contacts.find(own.name())) << "120 days, and 60 since something passed";
        // Forgotten, and met again by a card that lay beside a work.
        static_cast<void>(contacts.lived(std::chrono::days{60}));
        expect(!contacts.find(friend_.name()) && contacts.take(friend_.card, kNow).has_value() && contacts.find(friend_.name()));
    }
    std::filesystem::remove_all(root);
}};

// A file that is written again and not asked to last may hold nothing but zeros after a loss of power: a card is not
// written again for what passes with whoever's it is, and what may be lost lies beside the cards.
UTest Contacts__ACardIsNotWrittenForWhatPassed{"Contacts.ACardIsNotWrittenForWhatPassed", clause{"OFERRY-CONTACTS"}, [] {
    const auto root = std::filesystem::temp_directory_path() / std::format("oferry-cards-{:x}", std::random_device{}());
    const Node one{"one"}, two{"two"};
    std::filesystem::file_time_type written;
    {
        oferry::Contacts contacts{root, 20, 5};
        for (const auto* it : {&one, &two}) expect(contacts.take(it->card, kNow).has_value());
        std::filesystem::last_write_time(root / one.name(), std::filesystem::file_time_type::clock::now() - 24h);
        written = std::filesystem::last_write_time(root / one.name());
        static_cast<void>(contacts.lived(1h));
        contacts.passed(two.name());
        contacts.save();
        static_cast<void>(contacts.lived(1h));
        contacts.passed(one.name());
    }
    expect(std::filesystem::last_write_time(root / one.name()) == written) << "its file is as it was";
    expect(eq(oferry::Contacts{root, 20, 5}.nodes(1), std::vector{one.name()})) << "something passed with it last";
    // What lies beside them after a loss of power: half of it, nothing, or zeros.
    for (const std::uintmax_t left : {3, 0, 64}) {
        std::filesystem::resize_file(root / "lived", left == 64 ? 0 : left);
        std::filesystem::resize_file(root / "lived", left);
        oferry::Contacts contacts{root, 20, 5};
        expect(eq(contacts.size(), 2uz) && contacts.find(one.name()) && contacts.find(two.name()));
        expect(contacts.lived(std::chrono::days{89}).empty()) << "nobody is forgotten for it";
    }
    std::filesystem::remove_all(root);
}};

// Two on one computer cannot both be at the port, so what is sent and what is heard are one.
UTest Link__OnlyItsDomainCanTellWhoItIs{"Link.OnlyItsDomainCanTellWhoItIs", clause{"OFERRY-LINK"}, [] {
    const auto ours = seed("domain"), theirs = seed("another");
    const std::array<unsigned char, 8> one {1, 2, 3, 4, 5, 6, 7, 8}, two {8, 7, 6, 5, 4, 3, 2, 1};
    const auto a = oferry::says(ours, {7411, false}, one), b = oferry::says(ours, {7411, false}, two);
    expect(eq(oferry::hears(ours, a), std::optional{openferry::LinkSaid{7411, false}}) && !oferry::hears(theirs, a));
    // But for the word, the port and whether it asks the two have nothing in common.
    int same = 0;
    for (std::size_t i = 8; i < a.size(); ++i) same += a[i] == b[i];
    expect(same < 6) << same;

    struct Node {
        std::mutex               lock;
        std::vector<std::string> heard;
        oferry::Link::Finds      finds;
        std::vector<std::string> all() { const std::scoped_lock held{lock}; return heard; }
        oferry::Link             link(std::uint16_t listens, std::uint16_t port) {
            return {listens, [this] { return finds; }, [this](std::string at, bool) { const std::scoped_lock held{lock}; heard.push_back(std::move(at)); }, port};
        }
    };
    const auto within = [](milliseconds most, auto holds) {
        for (const auto until = std::chrono::steady_clock::now() + most; !holds() && std::chrono::steady_clock::now() < until;) std::this_thread::sleep_for(10ms);
        return holds();
    };
    const auto port = static_cast<std::uint16_t>(20000 + std::random_device{}() % 20000);
    Node       listens, speaks, stranger;
    listens.finds.secret = speaks.finds.secret = ours, stranger.finds.secret = theirs;
    auto one_link = listens.link(7411, port), two_link = speaks.link(7499, port), third = stranger.link(7498, port);
    static_cast<void>(third.say());
    if (!one_link.listening() || !two_link.say()) skip("this system lets no program send to all, or has no link");
    expect(!two_link.say()) << "not twice in a minute";
    if (!within(3s, [&] { return !listens.all().empty(); })) skip("what is sent to all does not come back to this computer");
    expect(eq(listens.all().size(), 1uz) && listens.all().front().ends_with(":7499")) << listens.all().front();
}};

// Two whose person said that they are of one owner: the one that joins has no secret yet, and what it says nobody can tell.
UTest Link__OneThatJoinsIsAnswered{"Link.OneThatJoinsIsAnswered", clause{"OFERRY-LINK"}, [] {
    const auto               ours = seed("domain");
    std::mutex               lock;
    std::vector<std::string> heard;
    std::atomic<bool>        lacks { false };
    const auto               port = static_cast<std::uint16_t>(20000 + std::random_device{}() % 20000);
    // What is at the port hears itself and the other. Of its own it takes nothing for another's; so what it answers is counted as sent.
    oferry::Link study{7411, [&] { return oferry::Link::Finds{.secret = ours, .joins = false, .lacks = lacks}; }, [&](std::string at, bool) { const std::scoped_lock held{lock}; heard.push_back(std::move(at)); }, port};
    oferry::Link lap{0, [] { return oferry::Link::Finds{.secret = {}, .joins = true, .lacks = false}; }, [](std::string, bool) {}, port};
    oferry::Link nobody{0, [] { return oferry::Link::Finds{}; }, [](std::string, bool) {}, port};
    if (!study.listening() || !lap.say(true)) skip("this system lets no program send to all, or has no link");
    expect(!nobody.say(true)) << "whoever has nobody to find says nothing";
    // Nobody is missing: it does not answer what it cannot tell, and may say of itself what it likes.
    std::this_thread::sleep_for(500ms);
    expect(study.say()) << "it had said nothing";
    lacks = true;
    std::this_thread::sleep_for(openferry::link_again + 200ms);
    expect(lap.say(true));
    std::this_thread::sleep_for(500ms);
    expect(!study.say(true)) << "it answered just now";
    const std::scoped_lock held{lock};
    expect(heard.empty());
}};

// Two that pair find each other though neither knows anything of the other; one that does not pair hears nothing of it.
UTest Link__ThoseThatPairHearEachOther{"Link.ThoseThatPairHearEachOther", clause{"OFERRY-LINK"}, clause{"OFERRY-PAIRING"}, [] {
    std::mutex               lock;
    std::vector<std::string> heard;
    const auto               port = static_cast<std::uint16_t>(20000 + std::random_device{}() % 20000);
    const auto               none = [] { return oferry::Link::Finds{}; };
    oferry::Link study{7411, none, [&](std::string at, bool pairs) { const std::scoped_lock held{lock}; heard.push_back(at + (pairs ? " pairs" : "")); }, port};
    oferry::Link lap{7499, none, [](std::string, bool) {}, port};
    if (!study.listening()) skip("another program is at the port");
    const auto all = [&] { const std::scoped_lock held{lock}; return heard; };
    lap.pairs(true);
    std::this_thread::sleep_for(openferry::pairs_again + 500ms);
    expect(all().empty()) << "nobody is at the first one";
    study.pairs(true);
    const auto until = std::chrono::steady_clock::now() + 5s;
    while (all().empty() && std::chrono::steady_clock::now() < until) std::this_thread::sleep_for(20ms);
    if (all().empty()) skip("what is sent to all does not come back to this computer");
    expect(eq(all().size(), 1uz) && all().front().ends_with(":7499 pairs")) << all().front();
}};

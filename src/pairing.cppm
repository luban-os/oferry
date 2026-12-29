// luban.oferry.pairing: two nodes become one owner's, while their person is at both (openferry 10.5 to 10.11). What is here finds out who
// the other is, shows what the two persons compare, and carries what each says to it. It takes nobody in: whoever holds the owner's
// key does, by what `others` has once both agreed; and it says so here (`added`), which the one that is taken in waits for.
export module luban.oferry.pairing;

import std;
export import luban.oferry.path;
export import openferry;

export namespace luban::oferry {

// Six decimal digits, the same whichever of the two asks; and what whoever read a line shows to the one that made it.
std::string digits(std::string_view one, std::string_view its_number, std::string_view other, std::string_view others_number);
std::string by_line(std::span<const unsigned char, 16> secret, std::string_view opens, std::string_view made);

// What a person carries from one node to the other, as text or as a picture of it.
struct Line {
    std::string              node;
    std::vector<std::string> at;
    std::string              secret;    // 32 hexadecimal digits
    std::int64_t             until { 0 };
};
Line         new_line(std::string node, std::vector<std::string> at, std::int64_t now);
std::string  text_of(const Line& line);
Result<Line> read_line(std::string_view text, std::int64_t now);

class Pairing {
public:
    struct Is {
        std::string node, called;
        bool        adds { false }, joins { false };    // its owner's key is here; it has no other nodes
    };
    struct Other {
        std::string     node, called;       // the second: as it calls itself
        std::string     digits;             // what both show; none: it is `lined`, and nothing is compared
        bool            lined { false };    // it proved that it knows the line, or made it
        openferry::Stays stays { openferry::Stays::neither };    // `one`: this node's owner is that of both
        bool            here { false }, there { false };         // who agreed
        // The other's, once this one may go by them: of the node, when both agreed; and before it of the owner, where that one stays, when
        // it said that it took this one in.
        std::string     cards;
        bool            told { false };     // where this one stays: that it took the other in was said to it
    };
    // `made`: the line that was made here. `read`: one that was made there.
    explicit Pairing(Is is, std::optional<Line> made = {}, std::optional<Line> read = {}, milliseconds most = openferry::pairs_for);
    ~Pairing();

    std::vector<Other> others() const;
    // The person said that the digits are the same, and that this one `stays`; `cards` go to the other. False: it is over with that one, or
    // something else follows. Or the person said that they are not: with that one it is over.
    bool agrees(std::string_view node, openferry::Stays stays, std::string cards);
    void refuses(std::string_view node);
    void added(std::string_view node);    // both agreed, and the owner of this node has taken that one in: `told` says when that one knows
    bool over() const;                    // its time is, and nobody waits to be taken in; or somebody ended it
    void end();
    const std::optional<Line>& reads() const;

    // Over one path, on the thread of whoever has it, until that is over. `first`: the line it began with. True: nothing is settled with whoever
    // is there, who may not pair yet or whose path was lost, and it can be opened again.
    bool opens(Lines& lines, const std::string& peer);
    void answers(Lines& lines, const std::string& peer, const Json& first);

    struct Impl;

private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace luban::oferry

module :private;

import mcpplibs.mwrap.libsodium;
import mcpplibs.mwrap.libsodium.macros;

namespace luban::oferry {

namespace {

using Clock = std::chrono::steady_clock;
using openferry::Stays;
namespace no = openferry::no;

constexpr auto        kUrlSafe = mcpplibs::mwrap::libsodium::macros::sodium_base64_VARIANT_URLSAFE_NO_PADDING;
constexpr auto        kAnswers = std::chrono::seconds{30};
constexpr auto        kLooks   = milliseconds{200};    // between looks at what the person said here
constexpr auto        kGoes    = std::chrono::seconds{2};
constexpr std::size_t kCalled  = 64, kPlaces = 16;

std::string some_bytes(std::size_t n) {
    oself::ready();
    std::string out(n, '\0');
    randombytes_buf(out.data(), out.size());
    return out;
}
std::string hex_of(std::string_view bytes) { return oself::hex(std::span{reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()}); }
std::optional<std::string> bytes_of(std::string_view hex) {
    std::string out(hex.size() / 2, '\0');
    std::size_t n = 0;
    if (hex.size() % 2 != 0 || sodium_hex2bin(reinterpret_cast<unsigned char*>(out.data()), out.size(), hex.data(), hex.size(), nullptr, &n, nullptr) != 0 || n != out.size()) return std::nullopt;
    return out;
}
Json refuses_with(std::string_view why) { return {{"no", why}}; }

// Whether these are the cards of the node that proved its name: its own, and before it the card of the owner it answers to.
bool are_of(const std::string& cards, std::string_view node, bool with_owner, std::int64_t now) {
    const auto all = oself::read_all(cards);
    if (!all || all->size() < (with_owner ? 2u : 1u)) return false;
    const auto read = [&](std::size_t i) { return oself::read_card((*all)[i].text(), now); };
    const auto is   = read(with_owner ? 1 : 0);
    if (!is || is->name() != node) return false;
    if (!with_owner) return true;
    const auto owner = read(0);
    return owner && owner->keys.subject() == openself::Subject::person && is->answers == owner->name();
}

}  // namespace

std::string digits(std::string_view one, std::string_view its, std::string_view other, std::string_view others) {
    if (other < one) std::swap(one, other), std::swap(its, others);
    const auto    digest = oself::bytes32(oself::sha256(std::format("{}\n{}\n{}\n{}\n{}\n", openferry::pair_word, one, other, its, others)));
    std::uint64_t value  = 0;
    for (std::size_t i = 0; i < 8; ++i) value = value << 8 | (*digest)[i];
    return std::format("{:06}", value % 1'000'000);
}

std::string by_line(std::span<const unsigned char, 16> secret, std::string_view opens, std::string_view made) {
    oself::ready();
    const auto                    text = std::format("{}\n{}\n{}\n", openferry::pair_word, opens, made);
    std::array<unsigned char, 32> out {};
    crypto_auth_hmacsha256_state  state {};
    crypto_auth_hmacsha256_init(&state, secret.data(), secret.size());
    crypto_auth_hmacsha256_update(&state, reinterpret_cast<const unsigned char*>(text.data()), text.size());
    crypto_auth_hmacsha256_final(&state, out.data());
    return oself::hex(out);
}

Line new_line(std::string node, std::vector<std::string> at, std::int64_t now) {
    return {.node = std::move(node), .at = std::move(at), .secret = hex_of(some_bytes(16)), .until = now + openferry::pairs_for.count()};
}

std::string text_of(const Line& line) {
    const auto  text = Json{{"node", line.node}, {"at", line.at}, {"secret", line.secret}, {"until", line.until}}.dump();
    std::string out(sodium_base64_encoded_len(text.size(), kUrlSafe), '\0');
    sodium_bin2base64(out.data(), out.size(), reinterpret_cast<const unsigned char*>(text.data()), text.size(), kUrlSafe);
    out.pop_back();
    return std::format("{}{}", openferry::line_word, out);
}

Result<Line> read_line(std::string_view text, std::int64_t now) {
    const auto wrong = std::unexpected(Fault::malformed);
    if (!text.starts_with(openferry::line_word)) return wrong;
    text.remove_prefix(openferry::line_word.size());
    std::string bytes(text.size(), '\0');
    std::size_t n = 0;
    if (sodium_base642bin(reinterpret_cast<unsigned char*>(bytes.data()), bytes.size(), text.data(), text.size(), nullptr, &n, nullptr, kUrlSafe) != 0) return wrong;
    bytes.resize(n);
    const auto is = Json::parse(bytes, nullptr, false);
    if (!is.is_object()) return wrong;
    const auto until = oself::number_in(is, "until");
    const auto at    = is.find("at");
    Line       out {.node = oself::text_in(is, "node").value_or(""), .at = {}, .secret = oself::text_in(is, "secret").value_or(""), .until = until.value_or(0)};
    if (!until || at == is.end() || !at->is_array() || at->empty() || at->size() > kPlaces || !openself::is_digest(out.node) || !openself::is_hex(out.secret, 32)) return wrong;
    for (const auto& one : *at) {
        if (!one.is_string()) return wrong;
        out.at.push_back(one.get<std::string>());
    }
    const auto apart = openferry::apart.count();
    if (out.until + apart < now) return std::unexpected(Fault::ended);
    if (out.until > now + openferry::pairs_for.count() + apart) return std::unexpected(Fault::late);
    return out;
}

struct Pairing::Impl {
    // What is known of one other, over however many paths it comes.
    struct One {
        std::string  number;                     // this node's, for this one
        milliseconds since { 0 };                // for how long this node had been pairing when it first said so to this one
        std::string  promised, others_number;    // the other's
        std::string  follows;                    // what it said beside its number, which it is held to
        Other        is;
        std::string  cards, theirs;              // of this node, once its person agreed; and the other's
        bool         refused { false }, added { false };
        std::optional<Clock::time_point> both;   // since when both agreed
        bool settles() const { return both && !refused && !added && Clock::now() - *both <= openferry::pair_waits; }
    };

    const Is                    is;
    const std::optional<Line>   made, read;
    const Clock::time_point     began { Clock::now() };
    const milliseconds          most;
    mutable std::mutex          lock;
    std::map<std::string, One, std::less<>> all;
    std::string                 used_by;         // the line that was made here
    bool                        ended { false };

    Impl(Is is, std::optional<Line> made, std::optional<Line> read, milliseconds most) : is(std::move(is)), made(std::move(made)), read(std::move(read)), most(most) {}

    // Nobody agrees any more.
    bool is_over() const { return ended || Clock::now() - began > most; }

    // This node's number for that one; nothing: there are too many already, or it is over with them. One that knows the line is none of
    // those that are counted: the bound is for digits that are tried.
    std::optional<One> begins(const std::string& peer, bool lined) {
        const std::scoped_lock held{lock};
        if (is_over() || peer == is.node) return std::nullopt;
        const auto it = all.find(peer);
        if (it != all.end()) return it->second.refused ? std::nullopt : std::optional{it->second};
        if (!lined && static_cast<std::size_t>(std::ranges::count_if(all | std::views::values, [](const One& one) { return !one.is.lined; })) >= openferry::pairs_with) return std::nullopt;
        return all.emplace(peer, One{.number = hex_of(some_bytes(32)), .since = std::chrono::duration_cast<milliseconds>(Clock::now() - began), .promised = {}, .others_number = {}, .follows = {}, .is = {.node = peer, .lined = lined}, .cards = {}, .theirs = {}, .both = {}}).first->second;
    }
    static std::string promise(const std::string& number) { return oself::sha256(*bytes_of(number)); }
    // It is held to what it promised first.
    bool promises(const std::string& peer, const std::optional<std::string>& promised) {
        const std::scoped_lock held{lock};
        auto& one = all.at(peer);
        if (!promised || !openself::is_digest(*promised) || is_over()) return false;
        if (one.promised.empty()) one.promised = *promised;
        return one.promised == *promised;
    }
    Json says_number(const One& one) const { return {{"number", one.number}, {"adds", is.adds}, {"joins", is.joins}, {"for", one.since.count()}, {"called", is.called}}; }
    bool hears_number(const std::string& peer, const Json& said, bool lined) {
        const auto number = oself::text_in(said, "number");
        if (!number || !openself::is_hex(*number, 64)) return false;
        const std::scoped_lock held{lock};
        auto& one = all.at(peer);
        if (one.refused || promise(*number) != one.promised) return false;
        const auto since   = std::max<std::int64_t>(0, oself::number_in(said, "for").value_or(0));
        const auto follows = std::format("{} {} {}", is_so(said, "adds"), is_so(said, "joins"), since);
        // The person may have agreed already to what followed from the first: it is that, or it is over with this one.
        if (!one.follows.empty() && one.follows != follows) return one.refused = true, false;
        if (one.follows.empty()) {
            one.follows   = follows;
            one.is.called = oself::text_in(said, "called").value_or("").substr(0, kCalled);
            one.is.stays  = openferry::stays({.node = is.node, .adds = is.adds, .joins = is.joins, .since = one.since}, {.node = peer, .adds = is_so(said, "adds"), .joins = is_so(said, "joins"), .since = milliseconds{since}});
        }
        one.others_number = *number;
        one.is.lined      = one.is.lined || lined;
        one.is.digits     = one.is.lined ? std::string{} : digits(is.node, one.number, peer, *number);
        return true;
    }

    const std::string& stays_of(const One& one) const { return one.is.stays == Stays::one ? is.node : one.is.node; }
    // Each tells the other as soon as its person agreed; until both did, or it is over. Then the one that stays says that it took the other in.
    void agree(Lines& lines, const std::string& peer) {
        bool told = false, heard = false;
        while (!told || !heard) {
            Json mine;
            {
                const std::scoped_lock held{lock};
                const auto&            one = all.at(peer);
                if (is_over() || one.refused) return;
                if (one.is.here && !told) mine = {{"agrees", true}, {"stays", stays_of(one)}, {"cards", one.cards}};
            }
            if (!mine.is_null()) {
                if (!lines.say(mine)) return;
                told = true;
                if (heard) break;    // what comes next may be that it is taken in, at once
            }
            const auto said = lines.object(kLooks);
            if (!said && lines.why() != Lines::Why::late) return;
            if (!said) continue;
            auto theirs = oself::text_in(*said, "cards").value_or("");
            const std::scoped_lock held{lock};
            auto& one = all.at(peer);
            if (is_over() || one.refused || !is_so(*said, "agrees")) return;
            if (oself::text_in(*said, "stays").value_or("") != stays_of(one) || !are_of(theirs, peer, one.is.stays == Stays::other, now())) return static_cast<void>(one.refused = true);
            one.is.there = heard = true, one.theirs = std::move(theirs);
            if (one.is.here && !one.both) one.both = Clock::now();
        }
        for (;;) {
            bool stays = false, added = false;
            {
                const std::scoped_lock held{lock};
                const auto&            one = all.at(peer);
                stays = one.is.stays == Stays::one, added = one.added;
                if (one.refused || (!added && (ended || !one.settles()))) return;
            }
            if (stays && added) {
                if (!lines.say({{"added", true}})) return;
                static_cast<void>(lines.line(kGoes));    // the other ends once it has read that
                const std::scoped_lock held{lock};
                return static_cast<void>(all.at(peer).is.told = true);
            }
            if (added) return;    // it said so over another path
            const auto said = lines.object(kLooks);
            if (!said && lines.why() != Lines::Why::late) return;
            if (said && !stays && is_so(*said, "added")) {
                const std::scoped_lock held{lock};
                return static_cast<void>(all.at(peer).added = true);
            }
        }
    }
    bool may_go_on(const std::string& peer) const {
        const std::scoped_lock held{lock};
        const auto&            one = all.at(peer);
        return !one.refused && !one.added && !is_over();
    }
    static std::int64_t now() { return std::chrono::duration_cast<milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }
};

Pairing::Pairing(Is is, std::optional<Line> made, std::optional<Line> read, milliseconds most) : impl_(std::make_unique<Impl>(std::move(is), std::move(made), std::move(read), most)) {}
Pairing::~Pairing() = default;

std::vector<Pairing::Other> Pairing::others() const {
    const std::scoped_lock held{impl_->lock};
    std::vector<Other>     out;
    for (const auto& one : impl_->all | std::views::values)
        if (!one.others_number.empty() && !one.refused) {
            out.push_back(one.is);
            if (!impl_->ended && (one.is.stays == Stays::one ? one.settles() : one.added)) out.back().cards = one.theirs;
        }
    return out;
}
bool Pairing::agrees(std::string_view node, Stays stays, std::string cards) {
    const std::scoped_lock held{impl_->lock};
    const auto             it = impl_->all.find(node);
    if (it == impl_->all.end() || impl_->is_over()) return false;
    auto& one = it->second;
    if (one.others_number.empty() || one.refused || stays == Stays::neither || one.is.stays != stays) return false;
    one.is.here = true, one.cards = std::move(cards);
    if (one.is.there && !one.both) one.both = Clock::now();
    return true;
}
void Pairing::added(std::string_view node) {
    const std::scoped_lock held{impl_->lock};
    if (const auto it = impl_->all.find(node); it != impl_->all.end() && it->second.is.stays == Stays::one && it->second.settles()) it->second.added = true;
}
void Pairing::refuses(std::string_view node) {
    const std::scoped_lock held{impl_->lock};
    if (const auto it = impl_->all.find(node); it != impl_->all.end()) it->second.refused = true;
}
bool Pairing::over() const {
    const std::scoped_lock held{impl_->lock};
    return impl_->ended || (impl_->is_over() && std::ranges::none_of(impl_->all | std::views::values, [](const Impl::One& one) { return one.settles() || (one.added && Clock::now() - *one.both <= openferry::pair_waits); }));
}
void Pairing::end() {
    const std::scoped_lock held{impl_->lock};
    impl_->ended = true;
}
const std::optional<Line>& Pairing::reads() const { return impl_->read; }

bool Pairing::opens(Lines& lines, const std::string& peer) {
    auto&      of   = *impl_;
    const bool lined = of.read && of.read->node == peer;
    const auto mine  = of.begins(peer, lined);
    if (!mine) return false;
    Json first {{"for", openferry::name_of(openferry::For::pair)}, {"promised", Impl::promise(mine->number)}};
    if (lined) {
        std::array<unsigned char, 16> secret {};
        std::ranges::copy(*bytes_of(of.read->secret), secret.begin());
        first["by"] = by_line(secret, of.is.node, peer);
    }
    const auto promised = lines.say(first) ? lines.object(kAnswers) : std::nullopt;
    if (promised && oself::text_in(*promised, "no") == no::full) return false;    // it has too many, or it is over with this one
    if (!promised || !is_so(*promised, "ok") || !of.promises(peer, oself::text_in(*promised, "promised"))) return of.may_go_on(peer);
    const auto number = lines.say(of.says_number(*mine)) ? lines.object(kAnswers) : std::nullopt;
    if (number && of.hears_number(peer, *number, lined)) of.agree(lines, peer);
    return of.may_go_on(peer);
}

void Pairing::answers(Lines& lines, const std::string& peer, const Json& first) {
    auto&      of    = *impl_;
    const auto by    = oself::text_in(first, "by");
    bool       lined = false;
    if (by) {
        std::array<unsigned char, 16> secret {};
        if (of.made) std::ranges::copy(*bytes_of(of.made->secret), secret.begin());
        const std::scoped_lock held{of.lock};
        lined = of.made && *by == by_line(secret, peer, of.is.node) && (of.used_by.empty() || of.used_by == peer);    // it is good once
        if (!lined) return static_cast<void>(lines.say(refuses_with(no::unknown)));
        of.used_by = peer;
    }
    const auto mine = of.begins(peer, lined);
    if (!mine || !of.promises(peer, oself::text_in(first, "promised"))) return static_cast<void>(lines.say(refuses_with(mine ? no::unknown : no::full)));
    const auto number = lines.say({{"ok", true}, {"promised", Impl::promise(mine->number)}}) ? lines.object(kAnswers) : std::nullopt;
    if (number && of.hears_number(peer, *number, lined) && lines.say(of.says_number(*mine))) of.agree(lines, peer);
}

}  // namespace luban::oferry

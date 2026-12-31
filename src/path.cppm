// luban.oferry.path: a path between two nodes, each of which has proved its name to the other (openferry 5): Noise XX over
// any stream, with the card of each and what it says of its key inside.
export module luban.oferry.path;

import std;
export import luban.oferry.stream;
export import openferry;

export namespace luban::oferry {

using openferry::Fault;
using oself::Bytes32;
template <class T>
using Result = std::expected<T, Fault>;

// The name of whoever says this in a statement of kind `path` that is good, where it is of the key that was proved (5.3) and for this:
// nothing, for a path as such, or `bus`, for one inside of it (5.6).
Result<std::string> proves(const oself::Statement& said, std::string_view key, std::int64_t now, std::string_view what = {});

// What a node shows to whoever is at the other end, who is to show the same: a path for one thing is none for another. Its key is made
// with it and kept nowhere.
class Proof {
public:
    using Card = std::function<std::string()>;                                           // the newest
    using Sign = std::function<std::optional<oself::Statement>(oself::Statement)>;       // as the node
    // `as`: for whom this node comes to the other, where that is not its owner (openferry 5.6).
    Proof(std::string name, Card card, Sign sign, std::string what = {}, std::string as = {});

    const std::string&         name() const { return name_; }
    const std::string&         what() const { return what_; }
    // The card and the statement; nothing where it cannot be signed now.
    std::optional<std::string> text(std::int64_t now);
    const Bytes32&             secret() const { return secret_; }

private:
    std::string  name_, what_, as_;
    Card         card_;
    Sign         sign_;
    Bytes32      secret_ {}, key_ {};
    std::mutex   lock_;
    std::string  said_;
    std::int64_t from_ { 0 }, until_ { 0 };
};

class Path final : public Stream {
public:
    ~Path() override;
    const oself::Card&  peer() const;         // as it came with the handshake
    const std::string&  name() const { return peer().name(); }
    const std::string&  as() const;           // for whom it came, by its own word; empty: its owner

    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override;
    bool                       write(std::string_view bytes) override;
    void                       end() override;

    struct Impl;
    explicit Path(std::unique_ptr<Impl> impl);

private:
    std::unique_ptr<Impl> impl_;
};

// Why there is none, in a line. Where the other proved who it is and the time alone is wrong, it is `node`, and its clock is `ahead` of
// this one's by so much or more, or behind it, below 0.
struct NoPath {
    std::string  why, node;
    milliseconds ahead {};
};

// Over a stream this node opened, or somebody else. Who opens one says who is `wanted`, and tells nobody else who it is itself. Whoever
// comes with another time is told this one's.
using Wanted = std::function<bool(const oself::Card&)>;
std::expected<std::unique_ptr<Path>, NoPath> open_path(Way over, Proof& self, const Wanted& wanted, std::int64_t now, milliseconds most);
std::expected<std::unique_ptr<Path>, NoPath> answer_path(Way over, Proof& self, std::int64_t now, milliseconds most);

}  // namespace luban::oferry

module :private;

import mcpplibs.mwrap.noise_c;
import mcpplibs.mwrap.libsodium;

namespace luban::oferry {

namespace {

namespace noise = mcpplibs::mwrap::noise_c::macros;

constexpr std::size_t kMessage = 65535, kTag = 16;    // of Noise: the longest message, and what is added to one

struct Free {
    void operator()(NoiseHandshakeState* s) const { noise_handshakestate_free(s); }
    void operator()(NoiseCipherState* s) const { noise_cipherstate_free(s); }
};
using Handshake = std::unique_ptr<NoiseHandshakeState, Free>;
using Cipher    = std::unique_ptr<NoiseCipherState, Free>;

bool well(int error) { return error == noise::NOISE_ERROR_NONE; }

std::string length_of(std::size_t n) { return {static_cast<char>(n >> 8), static_cast<char>(n & 255)}; }
std::size_t length_in(std::string_view two) { return static_cast<std::size_t>(static_cast<unsigned char>(two[0])) << 8 | static_cast<unsigned char>(two[1]); }

// The next message of the handshake with `inside`, and one that came: what was inside.
bool tell(NoiseHandshakeState* state, Lines& over, std::string_view inside) {
    std::vector<std::uint8_t> message(kMessage), payload(inside.begin(), inside.end());
    NoiseBuffer to {}, of {};
    noise::noise_buffer_set_output(to, message.data(), message.size());
    noise::noise_buffer_set_input(of, payload.data(), payload.size());
    return well(noise_handshakestate_write_message(state, &to, inside.empty() ? nullptr : &of))
        && over.write(length_of(to.size) + std::string{reinterpret_cast<const char*>(to.data), to.size});
}
std::optional<std::string> hear(NoiseHandshakeState* state, Lines& over, std::chrono::steady_clock::time_point until) {
    const auto left = [&] { return std::max(milliseconds{0}, std::chrono::ceil<milliseconds>(until - std::chrono::steady_clock::now())); };
    const auto size = over.bytes(2, left());
    auto       came = size ? over.bytes(length_in(*size), left()) : std::nullopt;
    if (!came) return std::nullopt;
    std::vector<std::uint8_t> payload(kMessage);
    NoiseBuffer of {}, to {};
    noise::noise_buffer_set_input(of, reinterpret_cast<std::uint8_t*>(came->data()), came->size());
    noise::noise_buffer_set_output(to, payload.data(), payload.size());
    if (!well(noise_handshakestate_read_message(state, &of, &to))) return std::nullopt;
    return std::string{reinterpret_cast<const char*>(to.data), to.size};
}

}  // namespace

// Who is at the other end, and for whom.
struct Peer {
    oself::Card card;
    std::string as;
};

struct Path::Impl {
    Lines        over;
    Peer         peer;
    Cipher       sends, reads;
    std::mutex   writing;
    std::size_t  next { 0 };    // the length of the message that is coming, where it was read already
    std::string  came;          // of the last one, not read yet
    bool         broken { false };

    Impl(Lines over, Peer peer, Cipher sends, Cipher reads) : over(std::move(over)), peer(std::move(peer)), sends(std::move(sends)), reads(std::move(reads)) {}
};

namespace {

using Made = std::expected<std::unique_ptr<Path>, NoPath>;
std::unexpected<NoPath> fails(std::string why) { return std::unexpected(NoPath{std::move(why), {}, {}}); }

// Who is at the other end, by what it said and the key the handshake proved.
std::expected<Peer, NoPath> who_is(const std::string& theirs, NoiseHandshakeState* state, const Proof& self, std::int64_t now) {
    std::array<std::uint8_t, 32> key {};
    if (!well(noise_dhstate_get_public_key(noise_handshakestate_get_remote_public_key_dh(state), key.data(), key.size()))) return fails("it has no key");
    const auto said = oself::read_all(theirs);
    if (!said || said->size() != 2) return fails("it did not say who it is");
    auto card = oself::read_card((*said)[0], now);
    if (!card) return fails(std::format("its card is not taken: {}", openself::name_of(card.error())));
    if (card->keys.subject() != openself::Subject::node) return fails("it is no node");
    const auto statement = oself::check((*said)[1], &card->keys, now);
    if (!statement) return fails(std::format("what it says of its key is not taken: {}", openself::name_of(statement.error())));
    if (const auto name = proves(*statement, oself::hex(key), now, self.what()); !name) return fails(std::format("it does not prove its name: {}", openferry::name_of(name.error())));
    if (card->name() == self.name()) return fails("it is this node");
    return Peer{std::move(*card), oself::text_in(statement->body, "as").value_or("")};
}
// The same, and where it would be good at the time it was said, by how much that is another.
std::expected<Peer, NoPath> who_is_now(const std::string& theirs, NoiseHandshakeState* state, const Proof& self, std::int64_t now) {
    auto is = who_is(theirs, state, self, now);
    if (is) return is;
    const auto said = oself::read_all(theirs);
    if (!said || said->size() != 2 || !(*said)[1].until) return is;
    const auto& proof = (*said)[1];
    const auto  apart = openferry::apart.count();
    const auto  ahead = proof.when > now + apart ? proof.when - now : *proof.until + apart < now ? *proof.until - now : 0;
    const auto  then  = ahead ? who_is(theirs, state, self, proof.when) : is;
    if (!then) return is;
    return std::unexpected(NoPath{"its clock is another", then->card.name(), milliseconds{ahead}});
}

Made made_with(Way over_, Proof& self, const Wanted* wanted, std::int64_t now, milliseconds most) {
    oself::ready();
    const auto until = std::chrono::steady_clock::now() + most;
    Lines      over{std::move(over_)};
    const auto mine = self.text(now);
    if (!mine) return fails("this node cannot sign now");
    NoiseHandshakeState* raw = nullptr;
    if (!well(noise_handshakestate_new_by_name(&raw, std::string{openferry::handshake}.c_str(), wanted ? noise::NOISE_ROLE_INITIATOR : noise::NOISE_ROLE_RESPONDER)))
        return fails("the handshake is not there");
    const Handshake state{raw};
    if (!well(noise_handshakestate_set_prologue(raw, openferry::prologue.data(), openferry::prologue.size()))
        || !well(noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(raw), self.secret().data(), self.secret().size()))
        || !well(noise_handshakestate_start(raw)))
        return fails("the handshake cannot begin");
    // -> e;  <- e, ee, s, es (who it is);  -> s, se (who it is)
    std::expected<Peer, NoPath> peer = fails("");
    if (wanted) {
        if (!tell(raw, over, {})) return fails("it ended at the beginning");
        const auto theirs = hear(raw, over, until);
        if (!theirs) return fails("it did not answer as a node does");
        if (!(peer = who_is_now(*theirs, raw, self, now))) return std::unexpected(std::move(peer.error()));
        if (!(*wanted)(peer->card)) return fails("it is another node");
        if (!tell(raw, over, *mine)) return fails("it ended in the handshake");
    } else {
        if (!hear(raw, over, until)) return fails("it did not begin as a node does");
        if (!tell(raw, over, *mine)) return fails("it ended in the handshake");
        const auto theirs = hear(raw, over, until);
        if (!theirs) return fails("it did not end the handshake");
        peer = who_is_now(*theirs, raw, self, now);
        if (!peer && peer.error().node.empty()) return std::unexpected(std::move(peer.error()));
    }
    NoiseCipherState *sends = nullptr, *reads = nullptr;
    if (!well(noise_handshakestate_split(raw, &sends, &reads))) return fails("the handshake did not end");
    if (peer) return std::make_unique<Path>(std::make_unique<Path::Impl>(std::move(over), std::move(*peer), Cipher{sends}, Cipher{reads}));
    // It hears why, and nothing else is done for it (openferry 5.3).
    Lines tells{std::make_unique<Path>(std::make_unique<Path::Impl>(std::move(over), Peer{}, Cipher{sends}, Cipher{reads}))};
    if (tells.object(std::max(milliseconds{0}, std::chrono::ceil<milliseconds>(until - std::chrono::steady_clock::now()))))
        static_cast<void>(tells.say({{"no", openferry::no::clock}, {"now", now}}));
    return std::unexpected(std::move(peer.error()));
}

}  // namespace

Result<std::string> proves(const oself::Statement& said, std::string_view key, std::int64_t now, std::string_view what) {
    const auto is = oself::text_in(said.body, "static");
    if (said.kind != openferry::kind::path || !said.until || !is || !openself::is_digest(*is)) return std::unexpected(Fault::malformed);
    if (*said.until - said.when > openferry::proves.count() || said.when > now + openferry::apart.count()) return std::unexpected(Fault::late);
    if (*said.until + openferry::apart.count() < now) return std::unexpected(Fault::ended);
    if (*is != key || oself::text_in(said.body, "for").value_or("") != what) return std::unexpected(Fault::other);
    return said.from;
}

Proof::Proof(std::string name, Card card, Sign sign, std::string what, std::string as) : name_(std::move(name)), what_(std::move(what)), as_(std::move(as)), card_(std::move(card)), sign_(std::move(sign)) {
    oself::ready();
    randombytes_buf(secret_.data(), secret_.size());
    crypto_scalarmult_base(key_.data(), secret_.data());
}

std::optional<std::string> Proof::text(std::int64_t now) {
    const std::scoped_lock held{lock_};
    if (now >= until_ || now < from_) {    // or the clock was set back
        const auto lasts = openferry::proves.count();
        oself::Json body = {{"static", oself::hex(key_)}};
        if (!what_.empty()) body["for"] = what_;
        if (!as_.empty()) body["as"] = as_;
        const auto said  = sign_({.kind = std::string{openferry::kind::path}, .from = name_, .when = now, .until = now + lasts, .body = std::move(body)});
        if (!said) return std::nullopt;
        said_  = said->text();
        from_  = now;
        until_ = now + lasts / 2;    // another long before this one has ended
    }
    return card_() + said_;
}

Path::Path(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Path::~Path() { impl_->over.end(); }
const oself::Card& Path::peer() const { return impl_->peer.card; }
const std::string& Path::as() const { return impl_->peer.as; }
void Path::end() { impl_->over.end(); }

std::optional<std::size_t> Path::read(std::span<char> into, milliseconds most) {
    auto&      p     = *impl_;
    const auto until = std::chrono::steady_clock::now() + most;
    const auto left  = [&] { return std::max(milliseconds{0}, std::chrono::ceil<milliseconds>(until - std::chrono::steady_clock::now())); };
    // Nothing: it is late, and what came of a message stays for the next time; else it has ended.
    const auto over = [&]() -> std::optional<std::size_t> {
        if (p.over.why() == Lines::Why::late) return std::nullopt;
        return 0;
    };
    while (p.came.empty()) {
        if (p.broken) return 0;
        if (p.next == 0) {
            const auto size = p.over.bytes(2, left());
            if (!size) return over();
            p.next = length_in(*size);
        }
        auto message = p.over.bytes(p.next, left());
        if (!message) return over();
        p.next = 0;
        NoiseBuffer inside {};
        noise::noise_buffer_set_inout(inside, reinterpret_cast<std::uint8_t*>(message->data()), message->size(), message->size());
        if (!well(noise_cipherstate_decrypt(p.reads.get(), &inside))) {
            p.broken = true;    // changed on its way: nothing after it is read either
            p.over.end();
            return 0;
        }
        message->resize(inside.size);
        p.came = std::move(*message);
    }
    const auto n = std::min(into.size(), p.came.size());
    std::ranges::copy_n(p.came.begin(), static_cast<std::ptrdiff_t>(n), into.begin());
    p.came.erase(0, n);
    return n;
}

bool Path::write(std::string_view bytes) {
    auto& p = *impl_;
    const std::scoped_lock held{p.writing};
    while (!bytes.empty()) {
        const auto  part = bytes.substr(0, kMessage - kTag);
        std::string message = length_of(part.size() + kTag);
        message += part;
        message.append(kTag, '\0');
        NoiseBuffer inside {};
        noise::noise_buffer_set_inout(inside, reinterpret_cast<std::uint8_t*>(message.data() + 2), part.size(), part.size() + kTag);
        if (!well(noise_cipherstate_encrypt(p.sends.get(), &inside)) || !p.over.write(message)) return false;
        bytes.remove_prefix(part.size());
    }
    return true;
}

std::expected<std::unique_ptr<Path>, NoPath> open_path(Way over, Proof& self, const Wanted& wanted, std::int64_t now, milliseconds most) {
    return made_with(std::move(over), self, &wanted, now, most);
}
std::expected<std::unique_ptr<Path>, NoPath> answer_path(Way over, Proof& self, std::int64_t now, milliseconds most) {
    return made_with(std::move(over), self, nullptr, now, most);
}

}  // namespace luban::oferry

// luban.oferry.quic: streams between two nodes over datagrams, where no connection can be made (openferry 5.8). Each is as a connection is to
// what is above it, and one that is stopped by what was lost stops no other. What was lost is sent again, and how much is under way, is for the
// transport of QUIC (RFC 9000, RFC 9002; ngtcp2). In the place of TLS is a key that the two make for each connection: whoever only listens
// cannot read, change or end it. Who the other is, is said by the path that a stream carries, as over a connection (openferry 5.2).
export module luban.oferry.quic;

import std;
export import luban.oferry.stream;
export import luban.oferry.udp;
import luban.oferry.stun;

export namespace luban::oferry {

class Quic {
public:
    using Conn = std::uint64_t;    // a connection, for as long as there is one; the address of the other may change under it
    // What it tells, on its own thread: nobody keeps it waiting.
    struct Events {
        std::function<void(Way, Conn)>                                      comes;     // another opened a stream
        std::function<void(std::string_view datagram, const Endpoint& from)> other;     // a datagram that is none of QUIC's (RFC 9443)
        std::function<void(Conn)>                                           silent;    // one that carries something said nothing for too long
    };
    Quic(std::unique_ptr<Udp> over, Events events);
    ~Quic();    // what was written to streams that were ended goes first, for a moment

    // The connection to whoever is at that address: the one there is, or one that is made.
    std::expected<Conn, std::string> connect(const Endpoint& to, milliseconds most, std::stop_token enough = {});
    // A stream on it, which is as a TCP connection is to what is above it.
    std::expected<Way, std::string>  open(Conn on, milliseconds most, std::stop_token enough = {});
    // The other is there now, as was shown otherwise: it is sent there from here on, and something is sent at once. Where its datagrams come from
    // another address, that is asked here, and sent to once it answers (openferry 5.8).
    void                             is_at(Conn on, const Endpoint& there);
    Udp&                             over();

    // How it is there: where the other is, and how long a word to it and one back take.
    struct Quality {
        Endpoint                  there;
        std::chrono::microseconds round {};
    };
    std::optional<Quality>           quality(Conn on) const;    // nothing: it is no more

    struct Impl;

private:
    std::shared_ptr<Impl> impl_;
};

// The keys of the connections, in place of those of TLS (openferry 5.8): the secret of the first packets, by the name the one that opens gave the
// other; what the two made by X25519, by all that was said for it; the secret of one direction at a level; that after a key update; and that by
// which the two ask another address of each other. Of each but the last, the key that seals, the start of the nonces and the key that hides the
// headers, one after another.
namespace datagram_keys {

using Secret = std::array<std::uint8_t, 32>;
Secret first(std::span<const std::uint8_t> name, bool opens);
Secret shared(const Secret& made, std::string_view said);
Secret secret(const Secret& shared, bool opens, bool meeting);
Secret next(const Secret& secret);
Secret asks(const Secret& shared);
std::array<std::uint8_t, 76> of(const Secret& secret);

}  // namespace datagram_keys

}  // namespace luban::oferry

module :private;

import mcpplibs.mwrap.libsodium;
import mcpplibs.mwrap.ngtcp2;
import openferry;

namespace luban::oferry {

namespace {

namespace q = mcpplibs::mwrap::ngtcp2::macros;
using Clock = std::chrono::steady_clock;
using Bytes = std::span<const std::uint8_t>;
using Key   = std::array<std::uint8_t, 32>;
using Name  = std::string;    // of a connection: what is at the head of its datagrams

constexpr std::size_t   kDatagram = 1200, kName = 12, kTag = 16, kIv = 12;
constexpr std::size_t   kHolds   = std::size_t{1} << 19;    // of a stream, written and not yet taken there
// Of a stream and of a connection: at first, what a stranger can make this keep; and what they grow to where what comes is read quickly.
constexpr std::uint64_t kWindow  = std::uint64_t{1} << 18, kWindows = std::uint64_t{1} << 20;
constexpr std::uint64_t kWidest  = std::uint64_t{1} << 23;    // of a stream; of a connection, twice this
constexpr std::uint64_t kStreams = 256;
// Strangers begin connections: so many at once, of one address, and of those that have not yet answered, of which the oldest goes for another.
constexpr std::size_t   kConnections = 256, kFromOne = 16, kBeginning = 256;
// One side says something so often; after so long without a word it may be gone, and after longer it is.
constexpr auto          kAlive = std::chrono::seconds{5}, kQuiet = std::chrono::seconds{8}, kGone = std::chrono::seconds{30};
constexpr auto          kAsks    = std::chrono::milliseconds{200};    // between two questions to another address of the other
constexpr auto          kUnused  = std::chrono::minutes{2};    // a connection without a stream
constexpr auto          kLast    = std::chrono::milliseconds{800};
constexpr std::uint32_t kVersion = openferry::datagrams, kSpoken = 1;    // on the wire; to the transport

ngtcp2_tstamp now() { return static_cast<ngtcp2_tstamp>(std::chrono::nanoseconds{Clock::now().time_since_epoch()}.count()); }
ngtcp2_duration ns(auto time) { return static_cast<ngtcp2_duration>(std::chrono::nanoseconds{time}.count()); }
const ngtcp2_cid& cid(ngtcp2_cid& into, std::string_view name) {
    into.datalen = name.size();
    std::ranges::copy(name, into.data);
    return into;
}
Name name_in(const ngtcp2_cid& one) { return {reinterpret_cast<const char*>(one.data), one.datalen}; }
Name some_name() {
    Name out(kName, '\0');
    randombytes_buf(out.data(), out.size());
    return out;
}

// The transport knows the versions of the RFCs alone, so to it this is version 1: each packet with a long header is renamed on its way in and out,
// what protects the packet covering the name the transport knows. False: one of them has another name, and the datagram is none of ours.
bool renamed(std::span<std::uint8_t> datagram, std::uint32_t from, std::uint32_t to) {
    const auto write = [](std::uint8_t* at, std::uint32_t version) { for (int i = 0; i < 4; ++i) at[i] = static_cast<std::uint8_t>(version >> (24 - 8 * i)); };
    for (std::size_t at = 0; at + 7 <= datagram.size() && (datagram[at] & 0x80);) {
        auto* const packet = datagram.data() + at;
        std::uint32_t is = 0;
        for (int i = 1; i <= 4; ++i) is = is << 8 | packet[i];
        if (is != from) return false;
        write(packet + 1, kSpoken);    // that its end is found
        ngtcp2_pkt_hd hd {};
        const auto head = ngtcp2_pkt_decode_hd_long(&hd, packet, datagram.size() - at);
        write(packet + 1, to);
        // One that does not read, or says more of itself than there is, is refused by the transport.
        if (head < 0 || hd.len > datagram.size() - at - static_cast<std::size_t>(head)) break;
        at += static_cast<std::size_t>(head) + hd.len;
    }
    return true;
}

// The key, the start of the nonces and the key of the headers, of one direction at one level.
struct Keys {
    Key                          key {}, head {};
    std::array<std::uint8_t, kIv> iv {};
};
Key derived(const Key& from, std::string_view what) {
    Key out {};
    static_cast<void>(crypto_kdf_hkdf_sha256_expand(out.data(), out.size(), what.data(), what.size(), from.data()));
    return out;
}
Key extracted(std::string_view salt, Bytes from) {
    Key out {};
    static_cast<void>(crypto_kdf_hkdf_sha256_extract(out.data(), reinterpret_cast<const unsigned char*>(salt.data()), salt.size(), from.data(), from.size()));
    return out;
}
Keys keys_of(const Key& secret) {
    Keys       out {.key = derived(secret, openferry::key_seals), .head = derived(secret, openferry::key_head), .iv = {}};
    const auto iv = derived(secret, openferry::key_iv);
    std::ranges::copy_n(iv.begin(), kIv, out.iv.begin());
    return out;
}

// What stands for an address where the transport asks whether it is another: who is there is looked at here.
struct Nowhere {
    ngtcp2_sockaddr_union at {};
    ngtcp2_path           path {};
    Nowhere() {
        at.sa.sa_family = static_cast<decltype(at.sa.sa_family)>(q::NGTCP2_AF_INET);
        path.local.addr = path.remote.addr = &at.sa;
        path.local.addrlen = path.remote.addrlen = sizeof(at.in);
    }
};

struct Connection;

// One stream, as both the transport and whoever reads and writes it have it. Under the lock of all.
struct Flow {
    std::int64_t             id { -1 };
    std::weak_ptr<Connection> of;
    std::deque<std::string>  goes;                        // written and not acknowledged: the transport reads it where it lies
    std::uint64_t            base { 0 }, sent { 0 }, written { 0 };    // where `goes` begins; what was given to the transport; all of it
    bool                     ends { false }, said { false };            // nothing more is written; and the other was told
    std::string              came;
    std::size_t              taken { 0 };                 // of it
    bool                     over { false }, gone { false };            // nothing more comes; nobody here reads or writes it any more
    bool                     blocked { false };
    std::condition_variable  changed;
};

struct Crypt {
    Key key {};
};

struct Connection : std::enable_shared_from_this<Connection> {
    Quic::Impl*                                   all;
    Quic::Conn                                    number { 0 };
    ngtcp2_conn*                                  quic { nullptr };
    Endpoint                                      at;
    bool                                          opened;             // by this side
    bool                                          meets { false }, ready { false }, over { false };
    std::string                                   why { "it did not answer in time" };
    Key                                           secret {}, mine {};
    std::string                                   hello, answers;     // what the two said first, as far as it came
    Key                                           shared {};
    std::list<Crypt>                              keys;               // the transport has their addresses
    std::map<std::int64_t, std::shared_ptr<Flow>> flows;
    std::int64_t                                  last { -1 };         // the stream that something was sent of last
    std::set<Name>                                names;
    Clock::time_point                             used { Clock::now() }, heard_at { Clock::now() };
    bool                                          told { false };      // that it is silent
    std::string                                   checks, called;      // the secret by which the two ask another address of each other, and its name
    std::optional<Endpoint>                       elsewhere;           // where its datagrams come from now, which is asked
    stun::Id                                      asked {};
    Clock::time_point                             asked_at {};
    ~Connection() { if (quic) ngtcp2_conn_del(quic); }
};

}  // namespace

struct Quic::Impl : std::enable_shared_from_this<Quic::Impl> {
    std::unique_ptr<Udp>                        udp;
    Events                                      events;
    mutable std::mutex                          lock;
    std::condition_variable_any                 changed;
    std::map<Name, std::shared_ptr<Connection>> by_name;
    std::vector<std::shared_ptr<Connection>>    all;
    std::vector<std::pair<Way, Conn>>           came;       // to be given when the lock is let go
    std::atomic<bool>                           over { false };
    Conn                                        numbers { 0 };
    std::uint64_t                               waits { 0 };    // until when whoever receives waits
    std::thread::id                             receives;       // the thread that does
    std::jthread                                runs;

    // ── what the transport asks of this ─────────────────────────────

    static Connection& of(void* one) { return *static_cast<Connection*>(one); }

    static int seals(std::uint8_t* out, const ngtcp2_crypto_aead*, const ngtcp2_crypto_aead_ctx* by, const std::uint8_t* text, std::size_t size, const std::uint8_t* nonce, std::size_t,
                     const std::uint8_t* beside, std::size_t beside_size) {
        return crypto_aead_chacha20poly1305_ietf_encrypt(out, nullptr, text, size, beside, beside_size, nullptr, nonce, static_cast<Crypt*>(by->native_handle)->key.data()) == 0 ? 0 : q::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    static int opens(std::uint8_t* out, const ngtcp2_crypto_aead*, const ngtcp2_crypto_aead_ctx* by, const std::uint8_t* text, std::size_t size, const std::uint8_t* nonce, std::size_t,
                     const std::uint8_t* beside, std::size_t beside_size) {
        return crypto_aead_chacha20poly1305_ietf_decrypt(out, nullptr, nullptr, text, size, beside, beside_size, nonce, static_cast<Crypt*>(by->native_handle)->key.data()) == 0 ? 0 : q::NGTCP2_ERR_DECRYPT;
    }
    static int masks(std::uint8_t* out, const ngtcp2_crypto_cipher*, const ngtcp2_crypto_cipher_ctx* by, const std::uint8_t* sample) {
        static constexpr std::array<std::uint8_t, 5> kNothing {};
        const auto count = static_cast<std::uint32_t>(sample[0] | sample[1] << 8 | sample[2] << 16) | static_cast<std::uint32_t>(sample[3]) << 24;
        return crypto_stream_chacha20_ietf_xor_ic(out, kNothing.data(), kNothing.size(), sample + 4, count, static_cast<Crypt*>(by->native_handle)->key.data()) == 0 ? 0 : q::NGTCP2_ERR_CALLBACK_FAILURE;
    }

    // The keys of one direction, as the transport takes them.
    struct Given {
        ngtcp2_crypto_aead_ctx   body {};
        ngtcp2_crypto_cipher_ctx head {};
        std::array<std::uint8_t, kIv> iv {};
    };
    static Given given(Connection& c, const Key& secret) {
        const auto keys = keys_of(secret);
        Given      out {.body = {&c.keys.emplace_back(keys.key)}, .head = {&c.keys.emplace_back(keys.head)}, .iv = keys.iv};
        return out;
    }
    // At first by what everybody sees, the name whoever opened it gave the other (RFC 9001 5.2).
    static int first_keys(Connection& c, const ngtcp2_cid& name) {
        const ngtcp2_crypto_ctx how {.aead = {nullptr, kTag}, .md = {}, .hp = {}, .max_encryption = std::uint64_t{1} << 62, .max_decryption_failure = std::uint64_t{1} << 36};
        ngtcp2_conn_set_initial_crypto_ctx(c.quic, &how);
        ngtcp2_conn_set_crypto_ctx(c.quic, &how);
        const auto goes = given(c, datagram_keys::first({name.data, name.datalen}, c.opened)), comes = given(c, datagram_keys::first({name.data, name.datalen}, !c.opened));
        return ngtcp2_conn_install_initial_key(c.quic, &comes.body, comes.iv.data(), &comes.head, &goes.body, goes.iv.data(), &goes.head, kIv);
    }
    // Then by what the two made, and by all that was said for it.
    static bool make_shared(Connection& c, std::string_view theirs) {
        Key point {}, made {};
        std::ranges::copy(theirs.substr(0, 32), point.begin());
        if (crypto_scalarmult(made.data(), c.secret.data(), point.data()) != 0) return false;
        const auto said = (c.opened ? c.hello + std::string{theirs.substr(0, 32)} : c.hello + std::string{reinterpret_cast<const char*>(c.mine.data()), 32});
        c.shared = datagram_keys::shared(made, said);
        sodium_memzero(made.data(), made.size());
        return true;
    }
    static bool installs(Connection& c, bool handshake, bool goes) {
        const auto secret = datagram_keys::secret(c.shared, goes == c.opened, handshake);
        const auto keys   = given(c, secret);
        const auto does   = handshake ? (goes ? ngtcp2_conn_install_tx_handshake_key : ngtcp2_conn_install_rx_handshake_key) : nullptr;
        if (handshake) return does(c.quic, &keys.body, keys.iv.data(), kIv, &keys.head) == 0;
        return (goes ? ngtcp2_conn_install_tx_key : ngtcp2_conn_install_rx_key)(c.quic, secret.data(), secret.size(), &keys.body, keys.iv.data(), kIv, &keys.head) == 0;
    }
    static std::string own_params(Connection& c) {
        std::string out(256, '\0');
        const auto  n = ngtcp2_conn_encode_local_transport_params(c.quic, reinterpret_cast<std::uint8_t*>(out.data()), out.size());
        out.resize(static_cast<std::size_t>(std::max<ngtcp2_ssize>(n, 0)));
        return out;
    }
    static bool takes_params(Connection& c, std::string_view theirs) {
        return ngtcp2_conn_decode_and_set_remote_transport_params(c.quic, reinterpret_cast<const std::uint8_t*>(theirs.data()), theirs.size()) == 0;
    }
    static bool says(Connection& c, ngtcp2_encryption_level at, std::string_view what) {
        return ngtcp2_conn_submit_crypto_data(c.quic, at, reinterpret_cast<const std::uint8_t*>(what.data()), what.size()) == 0;
    }
    static std::string sized(std::string_view what) { return std::string{static_cast<char>(what.size() >> 8), static_cast<char>(what.size() & 255)} + std::string{what}; }

    // -> a point and what this side takes;  <- a point;  <- what that side takes;  -> that it heard.
    static int begins(ngtcp2_conn* quic, void* user) {
        auto& c = of(user);
        if (first_keys(c, *ngtcp2_conn_get_dcid2(quic)) != 0) return q::NGTCP2_ERR_CALLBACK_FAILURE;
        const auto said = std::string{reinterpret_cast<const char*>(c.mine.data()), 32} + own_params(c);
        c.hello = sized(said);
        return says(c, NGTCP2_ENCRYPTION_LEVEL_INITIAL, c.hello) ? 0 : q::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    static int is_come_to(ngtcp2_conn*, const ngtcp2_cid* name, void* user) { return first_keys(of(user), *name) == 0 ? 0 : q::NGTCP2_ERR_CALLBACK_FAILURE; }

    static int hears_first(ngtcp2_conn* quic, ngtcp2_encryption_level level, std::uint64_t, const std::uint8_t* data, std::size_t size, void* user) {
        auto&      c    = of(user);
        const auto fail = [] { return q::NGTCP2_ERR_CRYPTO; };
        const std::string_view piece {reinterpret_cast<const char*>(data), size};
        if (!c.opened && level == NGTCP2_ENCRYPTION_LEVEL_INITIAL) {
            if ((c.hello += piece).size() > 600) return fail();
            const auto whole = c.hello.size() < 2 ? std::size_t{1} << 16 : std::size_t{static_cast<std::uint8_t>(c.hello[0])} << 8 | static_cast<std::uint8_t>(c.hello[1]);
            if (c.hello.size() < 2 + whole) return 0;
            if (c.hello.size() > 2 + whole || whole < 32 || c.ready) return fail();
            const auto theirs = std::string_view{c.hello}.substr(2);
            if (!make_shared(c, theirs) || !says(c, NGTCP2_ENCRYPTION_LEVEL_INITIAL, {reinterpret_cast<const char*>(c.mine.data()), 32}) || !takes_params(c, theirs.substr(32))
                || !installs(c, true, true) || !installs(c, true, false) || !says(c, NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE, sized(own_params(c))) || !installs(c, false, true)) return fail();
            return 0;
        }
        if (!c.opened && level == NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE) {
            if (piece != "ok" || c.meets) return fail();
            c.meets = true;
            if (!installs(c, false, false)) return fail();
            ngtcp2_conn_tls_handshake_completed(quic);
            return 0;
        }
        if (c.opened && level == NGTCP2_ENCRYPTION_LEVEL_INITIAL) {
            if (size != 32 || c.meets || !make_shared(c, piece) || !installs(c, true, true) || !installs(c, true, false)) return fail();
            c.meets = true;
            return 0;
        }
        if (c.opened && level == NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE) {
            if ((c.answers += piece).size() > 600) return fail();
            const auto whole = c.answers.size() < 2 ? std::size_t{1} << 16 : std::size_t{static_cast<std::uint8_t>(c.answers[0])} << 8 | static_cast<std::uint8_t>(c.answers[1]);
            if (c.answers.size() < 2 + whole) return 0;
            if (c.answers.size() > 2 + whole || !takes_params(c, std::string_view{c.answers}.substr(2)) || !says(c, NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE, "ok") || !installs(c, false, true) || !installs(c, false, false)) return fail();
            ngtcp2_conn_tls_handshake_completed(quic);
            return 0;
        }
        return fail();
    }
    static int is_met(ngtcp2_conn*, void* user) {
        auto& c = of(user);
        c.ready = true, c.heard_at = Clock::now();
        for (const auto b : datagram_keys::asks(c.shared)) c.checks += std::format("{:02x}", b);
        c.called = stun::name_of(c.checks);
        c.all->changed.notify_all();
        return 0;
    }
    static int other_keys(ngtcp2_conn*, std::uint8_t* rx_secret, std::uint8_t* tx_secret, ngtcp2_crypto_aead_ctx* rx, std::uint8_t* rx_iv, ngtcp2_crypto_aead_ctx* tx, std::uint8_t* tx_iv, const std::uint8_t* was_rx,
                          const std::uint8_t* was_tx, std::size_t size, void* user) {
        auto& c = of(user);
        for (const auto& [was, next, body, iv] : {std::tuple{was_rx, rx_secret, rx, rx_iv}, {was_tx, tx_secret, tx, tx_iv}}) {
            Key secret {};
            std::ranges::copy_n(was, static_cast<std::ptrdiff_t>(std::min(size, secret.size())), secret.begin());
            secret = datagram_keys::next(secret);
            std::ranges::copy(secret, next);
            const auto keys = keys_of(secret);
            body->native_handle = &c.keys.emplace_back(keys.key);
            std::ranges::copy(keys.iv, iv);
        }
        return 0;
    }
    static void forgets(void* user, void* key) {
        auto& c = of(user);
        std::erase_if(c.keys, [&](const Crypt& one) { return &one == key; });
    }

    static std::shared_ptr<Flow> flow(Connection& c, std::int64_t id) {
        const auto it = c.flows.find(id);
        return it == c.flows.end() ? nullptr : it->second;
    }
    static int is_opened(ngtcp2_conn*, std::int64_t id, void* user) {
        auto& c    = of(user);
        auto  one  = std::make_shared<Flow>();
        one->id = id, one->of = c.weak_from_this();
        c.flows.emplace(id, one);
        c.all->came.emplace_back(c.all->way(one), c.number);
        return 0;
    }
    static int brings(ngtcp2_conn*, std::uint32_t flags, std::int64_t id, std::uint64_t, const std::uint8_t* data, std::size_t size, void* user, void*) {
        auto&      c   = of(user);
        const auto one = flow(c, id);
        if (!one) return 0;
        if (!one->over) one->came.append(reinterpret_cast<const char*>(data), size);
        else ngtcp2_conn_extend_max_offset(c.quic, size);    // nobody reads it
        if (flags & q::NGTCP2_STREAM_DATA_FLAG_FIN) one->over = true;
        one->changed.notify_all();
        return 0;
    }
    static int is_taken(ngtcp2_conn*, std::int64_t id, std::uint64_t offset, std::uint64_t size, void* user, void*) {
        const auto one = flow(of(user), id);
        if (!one) return 0;
        for (const auto until = offset + size; !one->goes.empty() && one->base + one->goes.front().size() <= until;) one->base += one->goes.front().size(), one->goes.pop_front();
        one->changed.notify_all();
        of(user).all->changed.notify_all();    // the end of all waits for this
        return 0;
    }
    static int is_closed(ngtcp2_conn* quic, std::uint32_t, std::int64_t id, std::uint64_t, void* user, void*) {
        auto& c = of(user);
        if (const auto one = flow(c, id)) {
            one->over = one->ends = one->said = true;
            one->of.reset();
            one->changed.notify_all();
            c.flows.erase(id);
        }
        c.used = Clock::now();
        if (!ngtcp2_conn_is_local_stream2(quic, id)) ngtcp2_conn_extend_max_streams_bidi(quic, 1);
        c.all->changed.notify_all();
        return 0;
    }
    // The other reads no more, or will not say what is missing: nothing more is written.
    static int is_refused(ngtcp2_conn* quic, std::int64_t id, std::uint64_t, void* user, void*) {
        const auto one = flow(of(user), id);
        if (!one) return 0;
        one->ends = one->said = true;
        static_cast<void>(ngtcp2_conn_shutdown_stream_write(quic, 0, id, 0));
        one->changed.notify_all();
        return 0;
    }
    static int is_reset(ngtcp2_conn*, std::int64_t id, std::uint64_t, std::uint64_t, void* user, void*) {
        if (const auto one = flow(of(user), id)) one->over = true, one->changed.notify_all();
        return 0;
    }
    static int has_room(ngtcp2_conn*, std::int64_t id, std::uint64_t, void* user, void*) {
        if (const auto one = flow(of(user), id)) one->blocked = false;
        return 0;
    }
    static int has_room_for_more(ngtcp2_conn*, std::uint64_t, void* user) { return of(user).all->changed.notify_all(), 0; }
    static int names_it(ngtcp2_conn*, ngtcp2_cid* name, ngtcp2_stateless_reset_token* token, std::size_t size, void* user) {
        auto&      c   = of(user);
        const auto one = some_name();
        static_cast<void>(size);
        cid(*name, one);
        randombytes_buf(token->data, sizeof token->data);
        c.names.insert(one);
        c.all->by_name[one] = c.shared_from_this();
        return 0;
    }
    static int drops_it(ngtcp2_conn*, const ngtcp2_cid* name, void* user) {
        auto& c = of(user);
        c.names.erase(name_in(*name));
        c.all->by_name.erase(name_in(*name));
        return 0;
    }

    static const ngtcp2_callbacks& callbacks() {
        static const ngtcp2_callbacks all = [] {
            ngtcp2_callbacks out {};
            out.client_initial      = begins;
            out.recv_client_initial = is_come_to;
            out.recv_crypto_data    = hears_first;
            out.handshake_completed = is_met;
            out.encrypt = seals, out.decrypt = opens, out.hp_mask = masks;
            out.recv_stream_data         = brings;
            out.acked_stream_data_offset = is_taken;
            out.stream_open              = is_opened;
            out.stream_close             = is_closed;
            out.recv_retry               = [](ngtcp2_conn*, const ngtcp2_pkt_hd*, void*) { return q::NGTCP2_ERR_CALLBACK_FAILURE; };    // nobody asks for one
            out.extend_max_local_streams_bidi = has_room_for_more;
            out.rand                    = [](std::uint8_t* to, std::size_t size, const ngtcp2_rand_ctx*) { randombytes_buf(to, size); };
            out.get_new_connection_id2  = names_it;
            out.remove_connection_id    = drops_it;
            out.update_key              = other_keys;
            out.stream_reset            = is_reset;
            out.extend_max_stream_data  = has_room;
            out.delete_crypto_aead_ctx  = [](ngtcp2_conn*, ngtcp2_crypto_aead_ctx* one, void* user) { forgets(user, one->native_handle); };
            out.delete_crypto_cipher_ctx = [](ngtcp2_conn*, ngtcp2_crypto_cipher_ctx* one, void* user) { forgets(user, one->native_handle); };
            out.get_path_challenge_data2 = [](ngtcp2_conn*, ngtcp2_path_challenge_data* data, void*) { return randombytes_buf(data->data, sizeof data->data), 0; };
            out.recv_stop_sending        = is_refused;
            out.version_negotiation      = [](ngtcp2_conn*, std::uint32_t, const ngtcp2_cid*, void*) { return q::NGTCP2_ERR_CALLBACK_FAILURE; };
            return out;
        }();
        return all;
    }

    // ── connections ─────────────────────────────────────────────────

    std::shared_ptr<Connection> made(const Endpoint& at, const ngtcp2_pkt_hd* first) {
        auto c    = std::make_shared<Connection>();
        c->all    = this, c->at = at, c->opened = !first, c->number = ++numbers;
        randombytes_buf(c->secret.data(), c->secret.size());
        crypto_scalarmult_base(c->mine.data(), c->secret.data());
        ngtcp2_settings how {};
        q::ngtcp2_settings_default(&how);
        how.initial_ts       = now();
        how.cc_algo          = NGTCP2_CC_ALGO_CUBIC;
        how.max_tx_udp_payload_size = kDatagram;
        how.no_pmtud         = 1;    // what a network does to larger ones is not told here
        how.handshake_timeout = ns(std::chrono::seconds{10});
        how.max_stream_window = kWidest, how.max_window = 2 * kWidest;
        ngtcp2_transport_params takes {};
        q::ngtcp2_transport_params_default(&takes);
        takes.initial_max_stream_data_bidi_local = takes.initial_max_stream_data_bidi_remote = kWindow;
        takes.initial_max_data         = kWindows;
        takes.initial_max_streams_bidi = kStreams;
        takes.max_idle_timeout         = ns(kGone);
        takes.active_connection_id_limit = 2;
        takes.disable_active_migration = 1;
        ngtcp2_cid    theirs {}, ours {};
        const auto    own = some_name();
        const Nowhere nowhere;
        if (first) {
            takes.original_dcid = first->dcid, takes.original_dcid_present = 1;
            if (q::ngtcp2_conn_server_new(&c->quic, &first->scid, &cid(ours, own), &nowhere.path, first->version, &callbacks(), &how, &takes, nullptr, c.get()) != 0) return nullptr;
            c->names.insert(name_in(first->dcid));    // it is called so until it has heard the other
        } else if (q::ngtcp2_conn_client_new(&c->quic, &cid(theirs, some_name()), &cid(ours, own), &nowhere.path, kSpoken, &callbacks(), &how, &takes, nullptr, c.get()) != 0) return nullptr;
        ngtcp2_conn_set_keep_alive_timeout(c->quic, ns(kAlive));
        c->names.insert(own);
        for (const auto& name : c->names) by_name[name] = c;
        all.push_back(c);
        return c;
    }
    void ends(Connection& c, std::string why) {
        if (std::exchange(c.over, true)) return;
        if (!why.empty()) c.why = std::move(why);
        for (const auto& name : c.names) by_name.erase(name);
        for (auto& one : c.flows | std::views::values) {
            one->over = one->ends = one->said = true;
            one->of.reset();
            one->changed.notify_all();
        }
        c.flows.clear();
        changed.notify_all();
    }
    void sends(const Connection& c, std::span<std::uint8_t> datagram) {
        static_cast<void>(renamed(datagram, kSpoken, kVersion));
        udp->send(c.at, std::as_bytes(datagram));
    }
    void closes(Connection& c) {
        if (c.over || !c.quic) return;
        std::array<std::uint8_t, kDatagram> out {};
        Nowhere         nowhere;
        ngtcp2_pkt_info about {};
        ngtcp2_ccerr    well {};
        ngtcp2_ccerr_default(&well);
        const auto n = q::ngtcp2_conn_write_connection_close(c.quic, &nowhere.path, &about, out.data(), out.size(), &well, now());
        if (n > 0) sends(c, std::span{out}.first(static_cast<std::size_t>(n)));
        ends(c, "it was ended");
    }

    // Whose turn it is: of those that have something to say the one with the least, which is what somebody typed before a file; of two, in turn.
    static std::shared_ptr<Flow> next_of(Connection& c) {
        std::shared_ptr<Flow> out;
        std::uint64_t         least = 0;
        for (const auto& [id, one] : c.flows) {
            const auto waits = one->written - one->sent;
            if (one->blocked || (waits == 0 && !(one->ends && !one->said))) continue;
            const auto much = std::min<std::uint64_t>(waits, 4 * kDatagram);
            if (!out || much < least || (much == least && out->id <= c.last && id > c.last)) out = one, least = much;
        }
        return out;
    }
    // What can go goes.
    void says_all(Connection& c) {
        if (c.over) return;
        std::array<std::uint8_t, kDatagram> out;
        const auto at = now();
        for (;;) {
            const auto             one = c.ready ? next_of(c) : nullptr;
            std::array<ngtcp2_vec, 8> pieces {};
            std::size_t            count = 0;
            bool                   all_of_it = false;
            if (one) {
                auto skips = one->sent - one->base;
                for (auto& piece : one->goes) {
                    if (skips >= piece.size()) { skips -= piece.size(); continue; }
                    if (count == pieces.size()) break;
                    pieces[count++] = {reinterpret_cast<std::uint8_t*>(piece.data()) + skips, piece.size() - static_cast<std::size_t>(skips)};
                    skips = 0;
                }
                std::uint64_t holds = 0;
                for (const auto& p : std::span{pieces}.first(count)) holds += p.len;
                all_of_it = one->ends && one->sent + holds == one->written;
            }
            Nowhere         nowhere;
            ngtcp2_pkt_info about {};
            ngtcp2_ssize    took = -1;
            const auto n = q::ngtcp2_conn_writev_stream(c.quic, &nowhere.path, &about, out.data(), out.size(), &took, all_of_it ? q::NGTCP2_WRITE_STREAM_FLAG_FIN : q::NGTCP2_WRITE_STREAM_FLAG_NONE, one ? one->id : -1, pieces.data(), count, at);
            if (n < 0) {
                if (one && (n == q::NGTCP2_ERR_STREAM_DATA_BLOCKED)) { one->blocked = true; continue; }
                if (one && (n == q::NGTCP2_ERR_STREAM_SHUT_WR || n == q::NGTCP2_ERR_STREAM_NOT_FOUND)) { one->said = one->ends = true, one->sent = one->written; continue; }
                return ends(c, std::format("it cannot go on: {}", ngtcp2_strerror(static_cast<int>(n))));
            }
            if (one && took >= 0) {
                one->sent += static_cast<std::uint64_t>(took);
                if (all_of_it && one->sent == one->written) one->said = true;
                c.last = one->id;
            }
            if (n == 0) break;
            sends(c, std::span{out}.first(static_cast<std::size_t>(n)));
        }
        ngtcp2_conn_update_pkt_tx_time(c.quic, at);
        // Whoever receives looks at the times itself; another thread tells it that one came closer.
        if (std::this_thread::get_id() != receives && ngtcp2_conn_get_expiry2(c.quic) < waits) udp->wake();
    }

    void hears(std::span<std::byte> datagram, const Endpoint& from) {
        auto* const data = reinterpret_cast<std::uint8_t*>(datagram.data());
        if (datagram.empty()) return;
        if (!(data[0] & 0x40)) {
            const std::string_view text {reinterpret_cast<const char*>(data), datagram.size()};
            if (!is_a_check(text, from) && events.other) events.other(text, from);
            return;
        }
        if (!renamed({data, datagram.size()}, kVersion, kSpoken)) return;
        std::vector<std::pair<Way, Conn>> opened;
        {
            const std::scoped_lock held{lock};
            ngtcp2_version_cid     about {};
            if (over || ngtcp2_pkt_decode_version_cid(&about, data, datagram.size(), kName) != 0) return;
            const auto it = by_name.find(Name{reinterpret_cast<const char*>(about.dcid), about.dcidlen});
            auto       c  = it == by_name.end() ? nullptr : it->second;
            if (!c) {
                ngtcp2_pkt_hd first {};
                if (about.version != kSpoken || ngtcp2_accept(&first, data, datagram.size()) != 0 || first.dcid.datalen != kName || !takes_another(from)) return;
                if (!(c = made(from, &first))) return;
            }
            const Nowhere         nowhere;
            const ngtcp2_pkt_info nothing {};
            // One with a long header is counted where it is let go unread, and proves nothing once the two have met.
            const bool proves = !(data[0] & 0x80) && c->ready;
            const auto was    = received(*c);
            const int  r      = q::ngtcp2_conn_read_pkt(c->quic, &nowhere.path, &nothing, data, datagram.size(), now());
            if (proves && received(*c) != was) {
                c->heard_at = Clock::now(), c->told = false;
                if (from != c->at) asks(*c, from);
            }
            if (r == 0) says_all(*c);
            else if (r == q::NGTCP2_ERR_DRAINING) ends(*c, "it was ended there");
            else {
                closes(*c);
                c->why = std::format("it cannot go on: {}", ngtcp2_strerror(r));
            }
            opened = std::exchange(came, {});
        }
        for (auto& [way, on] : opened) events.comes(std::move(way), on);
    }
    bool takes_another(const Endpoint& from) {
        std::size_t                 same = 0, beginning = 0, there = 0;
        std::shared_ptr<Connection> oldest;
        for (const auto& c : all) {
            if (c->over) continue;
            const bool begins = !c->opened && !c->ready;
            if (begins && !oldest) oldest = c;
            beginning += begins, there += !begins, same += !c->opened && c->at.address == from.address;
        }
        if (!events.comes || there >= kConnections || same >= kFromOne) return false;
        if (beginning >= kBeginning) ends(*oldest, {});
        return true;
    }

    // ── where the other is ──────────────────────────────────────────

    // Its datagrams come from another address, as where a router gave it one. That address is asked by what only the two know, and until it
    // answers nothing else goes there: whoever writes another's address on a datagram sends them no more than a question.
    void asks(Connection& c, const Endpoint& there) {
        if (Clock::now() - c.asked_at < kAsks) return;
        c.elsewhere = there, c.asked_at = Clock::now();
        randombytes_buf(c.asked.data(), c.asked.size());
        says(there, stun::request(c.asked, c.called, c.checks));
    }
    void says(const Endpoint& to, std::string_view datagram) { udp->send(to, std::as_bytes(std::span{datagram})); }
    // Whether it is a question of one of the connections to this address, which is answered, or the answer to one.
    bool is_a_check(std::string_view datagram, const Endpoint& from) {
        const auto message = stun::read(datagram);
        if (!message) return false;
        const std::scoped_lock held{lock};
        for (const auto& c : all) {
            if (c->over || !c->ready) continue;
            if (message->asks && message->username == c->called) {
                if (const auto back = stun::answer(datagram, from, c->checks)) says(from, *back);
                return true;
            }
            if (!message->asks && c->elsewhere && message->id == c->asked) {
                if (stun::proves(datagram, c->checks) && from == *c->elsewhere) goes_to(*c, from);
                return true;
            }
        }
        return false;
    }
    void goes_to(Connection& c, const Endpoint& there) {
        c.at = there, c.elsewhere.reset();
        ngtcp2_conn_set_keep_alive_timeout(c.quic, 1);    // what is due is written at once
        says_all(c);
        if (!c.over) ngtcp2_conn_set_keep_alive_timeout(c.quic, ns(kAlive));
    }
    static std::uint64_t received(Connection& c) {
        ngtcp2_conn_info is {};
        q::ngtcp2_conn_get_conn_info2(c.quic, &is);
        return is.pkt_recv;
    }

    void run() {
        std::vector<std::byte> into(65536);
        {
            const std::scoped_lock held{lock};
            receives = std::this_thread::get_id();
        }
        while (!over) {
            std::uint64_t     until = now() + ns(std::chrono::seconds{1});
            std::vector<Conn> silent;
            {
                const std::scoped_lock held{lock};
                const auto at = now();
                for (const auto& c : std::vector{all}) {
                    if (c->over) continue;
                    if (ngtcp2_conn_get_expiry2(c->quic) <= at) {
                        if (const int r = ngtcp2_conn_handle_expiry(c->quic, at); r != 0) {
                            ends(*c, r == q::NGTCP2_ERR_HANDSHAKE_TIMEOUT ? "it did not answer in time" : "it is silent");
                            continue;
                        }
                        says_all(*c);
                    }
                    if (c->ready && c->flows.empty() && Clock::now() - c->used > kUnused) closes(*c);
                    if (c->ready && !c->flows.empty() && !c->told && Clock::now() - c->heard_at > kQuiet) c->told = true, silent.push_back(c->number);
                    if (!c->over) until = std::min<std::uint64_t>(until, ngtcp2_conn_get_expiry2(c->quic));
                }
                std::erase_if(all, [](const auto& c) { return c->over; });
                waits = until;
            }
            for (const auto on : silent)
                if (events.silent) events.silent(on);
            Endpoint   from;
            const auto at = now();
            if (until <= at) continue;
            if (const auto n = udp->receive(into, from, std::chrono::nanoseconds{until - at})) hears(std::span{into}.first(*n), from);
        }
    }

    // ── a stream, for whoever reads and writes it ───────────────────

    Way way(std::shared_ptr<Flow> one);
    std::shared_ptr<Connection> of_number(Conn on) const;
};

namespace {

class Over final : public Stream {
public:
    Over(std::shared_ptr<Quic::Impl> all, std::shared_ptr<Flow> one) : all_(std::move(all)), one_(std::move(one)) {}
    ~Over() override { end(); }
    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override {
        std::unique_lock held{all_->lock};
        auto&            f = *one_;
        if (!f.changed.wait_for(held, most, [&] { return f.taken < f.came.size() || f.over; })) return std::nullopt;
        const auto n = std::min(into.size(), f.came.size() - f.taken);
        if (n == 0) return 0;
        std::ranges::copy_n(f.came.begin() + static_cast<std::ptrdiff_t>(f.taken), static_cast<std::ptrdiff_t>(n), into.begin());
        // What was read goes, also where whoever reads never has all of it.
        if ((f.taken += n) >= f.came.size() / 2) f.came.erase(0, f.taken), f.taken = 0;
        // What was read makes room for more.
        if (const auto c = f.of.lock(); c && !c->over) {
            static_cast<void>(ngtcp2_conn_extend_max_stream_offset(c->quic, f.id, n));
            ngtcp2_conn_extend_max_offset(c->quic, n);
            if ((read_ += n) >= kWindow / 8) read_ = 0, all_->says_all(*c);
        }
        return n;
    }
    bool write(std::string_view bytes) override {
        while (!bytes.empty()) {
            std::unique_lock held{all_->lock};
            auto&            f = *one_;
            f.changed.wait(held, [&] { return f.ends || f.written - f.base < kHolds; });
            const auto c = f.of.lock();
            if (f.ends || !c || c->over) return false;
            const auto n = std::min(bytes.size(), kHolds / 4);
            f.goes.emplace_back(bytes.substr(0, n));
            f.written += n;
            bytes.remove_prefix(n);
            all_->says_all(*c);
        }
        return true;
    }
    void end() override {
        const std::scoped_lock held{all_->lock};
        auto& f = *one_;
        if (std::exchange(f.gone, true)) return;
        const auto c = f.of.lock();
        f.over = f.ends = true;
        f.changed.notify_all();
        if (!c || c->over) return;
        // What came and was not read makes room for the others; what comes from now on is let go.
        ngtcp2_conn_extend_max_offset(c->quic, f.came.size() - f.taken);
        f.came.clear(), f.taken = 0;
        static_cast<void>(ngtcp2_conn_shutdown_stream_read(c->quic, 0, f.id, 0));
        all_->says_all(*c);
    }

private:
    std::shared_ptr<Quic::Impl> all_;
    std::shared_ptr<Flow>       one_;
    std::size_t                 read_ { 0 };    // since the other was told
};

}  // namespace

Way Quic::Impl::way(std::shared_ptr<Flow> one) { return std::make_unique<Over>(shared_from_this(), std::move(one)); }

Quic::Quic(std::unique_ptr<Udp> over, Events events) : impl_(std::make_shared<Impl>()) {
    static_cast<void>(sodium_init());
    impl_->udp = std::move(over), impl_->events = std::move(events);
    impl_->runs = std::jthread{[is = impl_.get()] { is->run(); }};
}
Quic::~Quic() {
    {
        // What was written and ended before goes, as it does with a connection of the system's.
        std::unique_lock held{impl_->lock};
        impl_->changed.wait_for(held, kLast, [&] { return std::ranges::all_of(impl_->all, [](const auto& c) { return c->over || std::ranges::all_of(c->flows | std::views::values, [](const auto& f) { return f->goes.empty() && f->said; }); }); });
        for (const auto& c : std::vector{impl_->all}) impl_->closes(*c);
        impl_->over = true;
    }
    impl_->udp->wake();
    impl_->runs = {};
    const std::scoped_lock held{impl_->lock};
    impl_->all.clear(), impl_->by_name.clear();
}
Udp& Quic::over() { return *impl_->udp; }

std::shared_ptr<Connection> Quic::Impl::of_number(Conn on) const {
    for (const auto& c : all)
        if (c->number == on && !c->over) return c;
    return nullptr;
}

std::expected<Quic::Conn, std::string> Quic::connect(const Endpoint& to, milliseconds most, std::stop_token enough) {
    auto&            is = *impl_;
    std::unique_lock held{is.lock};
    std::shared_ptr<Connection> c;
    for (const auto& one : is.all)
        if (!one->over && one->at == to && (one->ready ? Clock::now() - one->heard_at < kQuiet : one->opened)) c = one;
    if (!c) {
        if (!(c = is.made(to, nullptr))) return std::unexpected("no connection can be begun");
        is.says_all(*c);
    }
    const std::stop_callback wakes {enough, [&] { is.changed.notify_all(); }};
    is.changed.wait_for(held, most, [&] { return c->ready || c->over || is.over || enough.stop_requested(); });
    if (!c->ready || c->over) return std::unexpected(c->why);
    return c->number;
}

std::expected<Way, std::string> Quic::open(Conn on, milliseconds most, std::stop_token enough) {
    auto&            is = *impl_;
    const auto       until = Clock::now() + most;
    std::unique_lock held{is.lock};
    const auto       c = is.of_number(on);
    if (!c || !c->ready) return std::unexpected("the connection is no more");
    auto                     one = std::make_shared<Flow>();
    const std::stop_callback wakes {enough, [&] { is.changed.notify_all(); }};
    for (;;) {
        const int r = ngtcp2_conn_open_bidi_stream(c->quic, &one->id, nullptr);
        if (r == 0) break;
        if (r != q::NGTCP2_ERR_STREAM_ID_BLOCKED) return std::unexpected("it opens no stream");
        if (!is.changed.wait_until(held, until, [&] { return c->over || enough.stop_requested() || ngtcp2_conn_get_streams_bidi_left2(c->quic) > 0; }) || c->over || enough.stop_requested()) return std::unexpected("there are too many already");
    }
    one->of = c;
    c->flows.emplace(one->id, one);
    c->used = Clock::now();
    return is.way(std::move(one));
}

void Quic::is_at(Conn on, const Endpoint& there) {
    const std::scoped_lock held{impl_->lock};
    if (const auto c = impl_->of_number(on); c && c->ready) impl_->goes_to(*c, there);
}

std::optional<Quic::Quality> Quic::quality(Conn on) const {
    const std::scoped_lock held{impl_->lock};
    const auto             c = impl_->of_number(on);
    if (!c || !c->ready) return std::nullopt;
    ngtcp2_conn_info is {};
    q::ngtcp2_conn_get_conn_info2(c->quic, &is);
    return Quality{c->at, std::chrono::microseconds{is.smoothed_rtt / 1000}};
}

namespace datagram_keys {

Secret first(std::span<const std::uint8_t> name, bool opens) { return derived(extracted(openferry::prologue, name), opens ? openferry::secrets[0] : openferry::secrets[1]); }
Secret shared(const Secret& made, std::string_view said) { return extracted(said, made); }
Secret secret(const Secret& shared, bool opens, bool meeting) { return derived(shared, openferry::secrets[(meeting ? 2 : 4) + (opens ? 0 : 1)]); }
Secret next(const Secret& secret) { return derived(secret, openferry::key_next); }
Secret asks(const Secret& shared) { return derived(shared, openferry::key_asks); }
std::array<std::uint8_t, 76> of(const Secret& secret) {
    const auto keys = keys_of(secret);
    std::array<std::uint8_t, 76> out {};
    std::ranges::copy(keys.key, out.begin());
    std::ranges::copy(keys.iv, out.begin() + 32);
    std::ranges::copy(keys.head, out.begin() + 44);
    return out;
}

}  // namespace datagram_keys

}  // namespace luban::oferry

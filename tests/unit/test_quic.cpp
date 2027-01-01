// Streams over datagrams, upon the tests' network (tests/support).
import std;
import luban.oferry.quic;
import openferry;
import luban.oferry.testing.net;
import mcpplibs.mtest;
import mcpplibs.os.net;

using namespace mcpplibs::mtest;
using namespace std::chrono_literals;
using namespace luban::oferry;

namespace {

using Clock = std::chrono::steady_clock;
namespace net = mcpplibs::os::net;

using testing::Net;
using testing::Weather;

// A place on the test's network, as this library takes datagrams.
class Place final : public Udp {
public:
    explicit Place(std::unique_ptr<Net::Place> of) : of_(std::move(of)) {}
    Endpoint here() const override { return of_->here(); }
    void send(const Endpoint& to, std::span<const std::byte> bytes) override { of_->send(to, bytes); }
    std::optional<std::size_t> receive(std::span<std::byte> into, Endpoint& from, std::chrono::nanoseconds most) override { return of_->receive(into, from, most); }
    void wake() override { of_->wake(); }

private:
    std::unique_ptr<Net::Place> of_;
};
std::unique_ptr<Udp> at(Net& net, const Endpoint& where) { return std::make_unique<Place>(net.at(where)); }

const Endpoint kStudy {net::address::v4(10, 0, 0, 1), 7411}, kLap {net::address::v4(10, 0, 0, 2), 7411};

// A stream to whoever is at that address, over a connection to it.
std::expected<Way, std::string> open_to(Quic& from, const Endpoint& to, milliseconds most, std::stop_token enough = {}) {
    const auto on = from.connect(to, most, enough);
    if (!on) return std::unexpected(on.error());
    return from.open(*on, most, enough);
}

// Two nodes upon it; who comes to the first is given to `does`.
struct Two {
    Net                       net;
    std::mutex                lock;
    std::vector<std::jthread> serves;
    Quic                      study, lap;
    Two(Weather weather, std::function<void(Way)> does)
        : net(weather), study(at(net, kStudy), {.comes = [this, does = std::move(does)](Way way, Quic::Conn) {
              const std::scoped_lock held{lock};
              serves.emplace_back([does, way = std::make_shared<Way>(std::move(way))] { does(std::move(*way)); });
          }, .other = {}, .silent = {}}), lap(at(net, kLap), {}) {}
};

void gives_back(Way way) {
    std::vector<char> piece(1 << 16);
    for (;;) {
        const auto n = way->read(piece, 1min);
        if (!n || *n == 0 || !way->write({piece.data(), *n})) return;
    }
}
std::string all_of(Stream& way, std::size_t n, milliseconds most = 60s) {
    std::string       out;
    std::vector<char> piece(1 << 16);
    const auto        until = Clock::now() + most;
    while (out.size() < n && Clock::now() < until) {
        const auto got = way.read(piece, 1s);
        if (got && *got == 0) break;
        if (got) out.append(piece.data(), *got);
    }
    return out;
}
std::string some(std::size_t n) {
    std::string out(n, '\0');
    std::mt19937 any {3};
    for (auto& c : out) c = static_cast<char>(any());
    return out;
}

}  // namespace

UTest Quic__AStreamIsAsAConnectionIs{"Quic.AStreamIsAsAConnectionIs", [] {
    for (const auto& weather : {Weather{}, Weather{.delay = 10ms, .loss = 0.05}}) {
        Two two {weather, gives_back};
        const auto on = two.lap.connect(kStudy, 10s);
        expect(fatal(on.has_value())) << (on ? "" : on.error());
        auto way = two.lap.open(*on, 10s);
        expect(fatal(way.has_value())) << (way ? "" : way.error());
        expect(two.lap.quality(*on).value_or(Quic::Quality{}).there == kStudy);
        expect((*way)->write("hello") && eq(all_of(**way, 5), std::string{"hello"}));
        // Much more than any window, both ways at once; on the line that loses, less of it.
        const auto   much = some(weather.loss > 0 ? 600'000 : 3'000'000);
        std::jthread writes {[&] { expect((*way)->write(much)); }};
        expect(all_of(**way, much.size()) == much);
        writes.join();
        std::array<char, 8> none {};
        expect(!(*way)->read(none, 30ms).has_value());
        (*way)->end();
        expect(eq((*way)->read(none, 1s).value_or(9), 0uz) && !(*way)->write("x"));
    }
}};

// What is written before the end arrives, and then the end does.
UTest Quic__WhatWasWrittenArrivesBeforeTheEnd{"Quic.WhatWasWrittenArrivesBeforeTheEnd", [] {
    std::promise<std::string> came;
    const auto much = some(400'000);
    {
        Two two {{.delay = 5ms, .loss = 0.02}, [&](Way way) { came.set_value(all_of(*way, much.size() + 1)); }};
        auto way = open_to(two.lap, kStudy, 10s);
        expect(fatal(way.has_value()));
        expect((*way)->write(much));
        way->reset();
        auto got = came.get_future();
        expect(fatal(got.wait_for(20s) == std::future_status::ready));
        expect(got.get() == much);
    }
}};

UTest Quic__WhoeverIsNotThereIsNotReached{"Quic.WhoeverIsNotThereIsNotReached", [] {
    Net  net;
    Quic lap {at(net, kLap), {}};
    const auto from = Clock::now();
    const auto on   = lap.connect(kStudy, 700ms);
    expect(!on.has_value() && Clock::now() - from < 2s);
    std::stop_source enough;
    std::jthread stops {[&] { std::this_thread::sleep_for(100ms); enough.request_stop(); }};
    expect(!lap.connect(kStudy, 10s, enough.get_token()).has_value() && Clock::now() - from < 3s);
}};

UTest Quic__TheSystemsDatagramsByBothItsAddresses{"Quic.TheSystemsDatagramsByBothItsAddresses", [] {
    auto one = udp(), other = udp();
    expect(fatal(one.has_value() && other.has_value()));
    const auto port = (*one)->here().port;
    std::mutex                lock;
    std::vector<std::jthread> serves;
    Quic study {std::move(*one), {.comes = [&](Way way, Quic::Conn) {
        const std::scoped_lock held{lock};
        serves.emplace_back([way = std::make_shared<Way>(std::move(way))] { gives_back(std::move(*way)); });
    }, .other = {}, .silent = {}}};
    Quic lap {std::move(*other), {}};
    const auto much = some(1'000'000);
    for (const auto& to : {Endpoint{net::address::loopback_v4(), port}, Endpoint{net::address::loopback_v6(), port}}) {
        auto way = open_to(lap, to, 10s);
        expect(fatal(way.has_value())) << to.to_string() << (way ? "" : way.error());
        std::jthread writes {[&] { expect((*way)->write(much)); }};
        expect(all_of(**way, much.size()) == much) << to.to_string();
    }
}};

// Whatever comes to the port: noise, what begins as a message of STUN or a packet of QUIC does and is none, and packets that say more of
// themselves than there is.
UTest Quic__WhateverStrangersSendItGoesOn{"Quic.WhateverStrangersSendItGoesOn", [] {
    Two two {{}, gives_back};
    const Endpoint stranger {net::address::v4(10, 0, 0, 9), 1};
    auto          place = two.net.at(stranger);
    std::mt19937  any {11};
    const auto    some_of = [&](std::size_t most) {
        std::vector<std::byte> out(any() % most);
        for (auto& b : out) b = static_cast<std::byte>(any());
        return out;
    };
    const auto version = [](std::vector<std::byte>& packet, std::size_t at) {
        for (int i = 0; i < 4; ++i) packet[at + i] = static_cast<std::byte>(openferry::datagrams >> (24 - 8 * i));
    };
    for (int i = 0; i < 3000; ++i) {
        auto packet = some_of(1500);
        if (packet.size() >= 40) {
            switch (i % 4) {
                case 1: packet[0] = std::byte{0xc0}, packet[5] = std::byte{12}, packet[18] = std::byte{12}, version(packet, 1); break;    // a long header
                case 2: packet[0] = std::byte{0x40}; break;    // a short one
                case 3: packet[0] = std::byte{0}, packet[4] = std::byte{0x21}, packet[5] = std::byte{0x12}, packet[6] = std::byte{0xa4}, packet[7] = std::byte{0x42}; break;    // STUN
            }
        }
        if (i % 16 == 1) {
            // A handshake packet of 1200 bytes whose length is all but the largest there is.
            packet.assign(1200, std::byte{0});
            packet[0] = std::byte{0xe0}, packet[5] = std::byte{8}, packet[14] = std::byte{8};
            version(packet, 1);
            for (int k = 23; k < 31; ++k) packet[k] = std::byte{0xff};
        }
        place->send(kStudy, packet);
    }
    auto way = open_to(two.lap, kStudy, 10s);
    expect(fatal(way.has_value())) << (way ? "" : way.error());
    expect((*way)->write("after all that") && eq(all_of(**way, 14), std::string{"after all that"}));
}};

// Somebody types while a file goes over the same connection, on a line that loses one datagram of a hundred.
UTest Quic__WhatIsTypedWaitsForNoFile{"Quic.WhatIsTypedWaitsForNoFile", [] {
    Two two {{.delay = 20ms, .loss = 0.01, .rate = 2'500'000}, gives_back};
    auto types = open_to(two.lap, kStudy, 10s), file = open_to(two.lap, kStudy, 10s);
    expect(fatal(types.has_value() && file.has_value()));
    std::atomic<bool>   over { false };
    std::atomic<std::uint64_t> bytes { 0 };
    std::jthread writes {[&] { for (const auto piece = some(50'000); !over;) static_cast<void>((*file)->write(piece)); }};
    std::jthread reads {[&] { std::vector<char> piece(1 << 16); while (!over) if (const auto n = (*file)->read(piece, 100ms)) bytes += *n; }};
    std::this_thread::sleep_for(1s);
    std::vector<double> took;
    const auto from = Clock::now();
    const auto was  = bytes.load();
    for (int i = 0; i < 100; ++i) {
        const auto at = Clock::now();
        expect(fatal((*types)->write("k") && eq(all_of(**types, 1, 10s), std::string{"k"})));
        took.push_back(std::chrono::duration<double, std::milli>(Clock::now() - at).count());
    }
    const auto seconds = std::chrono::duration<double>(Clock::now() - from).count();
    over = true;
    (*file)->end();
    std::ranges::sort(took);
    std::println(std::cerr, "a key and its echo: {:.0f} ms, the longest of {} {:.0f} ms; beside it {:.1f} MB/s each way; lost {} of {}", took[took.size() / 2], took.size(), took.back(),
                 static_cast<double>(bytes - was) / 1e6 / seconds, two.net.lost.load(), two.net.sent.load());
    expect(took[took.size() / 2] < 200 && took.back() < 1500);
}};

namespace {

// One whose router gives it another address, or that writes the address of somebody else on what it sends.
class Moving final : public Udp {
public:
    Moving(Net& net, const Endpoint& first, const Endpoint& then) : first_(net.at(first)), then_(net.at(then)) {}
    Endpoint here() const override { return first_->here(); }
    void send(const Endpoint& to, std::span<const std::byte> bytes) override { (elsewhere ? *then_ : *first_).send(to, bytes); }
    std::optional<std::size_t> receive(std::span<std::byte> into, Endpoint& from, std::chrono::nanoseconds most) override {
        // Somebody else's address is theirs: what goes there is not heard here.
        auto& at = elsewhere && !lies ? *then_ : *first_;
        return at.receive(into, from, std::min(most, std::chrono::nanoseconds{20ms}));
    }
    void wake() override { first_->wake(), then_->wake(); }
    // How much came to the address that is somebody else's.
    std::size_t came_there() {
        std::vector<std::byte> into(2000);
        Endpoint               from;
        std::size_t            bytes = 0;
        while (const auto n = then_->receive(into, from, 1ms)) bytes += *n;
        return bytes;
    }
    std::atomic<bool> elsewhere { false }, lies { false };

private:
    std::unique_ptr<Net::Place> first_, then_;
};

const Endpoint kOther {net::address::v4(10, 9, 9, 9), 5000};

}  // namespace

// A connection goes on where a router gives one of the two another address: that is asked, and sent to once it answers.
UTest Quic__AnotherAddressOfTheOtherIsFollowed{"Quic.AnotherAddressOfTheOtherIsFollowed", [] {
    Two   two {{.delay = 5ms}, gives_back};
    auto  place = std::make_unique<Moving>(two.net, Endpoint{net::address::v4(10, 0, 0, 3), 1}, kOther);
    auto& moves = *place;
    Quic  third {std::move(place), {}};
    auto  way = open_to(third, kStudy, 10s);
    expect(fatal(way.has_value() && (*way)->write("before") && eq(all_of(**way, 6), std::string{"before"})));
    moves.elsewhere = true;
    const auto from = Clock::now();
    expect(fatal((*way)->write("after") && eq(all_of(**way, 5, 10s), std::string{"after"})));
    expect(Clock::now() - from < 3s) << std::chrono::duration<double>(Clock::now() - from).count();
    const auto much = some(1'000'000);
    std::jthread writes {[&] { static_cast<void>((*way)->write(much)); }};
    expect(all_of(**way, much.size(), 20s) == much);
}};

// Whoever is at the other end cannot have what it is sent go to somebody who did not ask for it.
UTest Quic__NobodyElseIsSentWhatOneAsksFor{"Quic.NobodyElseIsSentWhatOneAsksFor", [] {
    Net  network {{.delay = 2ms}};
    auto place = std::make_unique<Moving>(network, kLap, kOther);
    auto& lies = *place;
    std::promise<std::shared_ptr<Way>> comes;
    Quic study {at(network, kStudy), {.comes = [&](Way way, Quic::Conn) { comes.set_value(std::make_shared<Way>(std::move(way))); }, .other = {}, .silent = {}}};
    Quic lap {std::move(place), {}};
    auto way = open_to(lap, kStudy, 10s);
    expect(fatal(way.has_value() && (*way)->write("x")));
    const auto there = comes.get_future().get();
    expect(fatal(eq(all_of(**there, 1), std::string{"x"})));
    lies.lies = lies.elsewhere = true;
    static_cast<void>((*way)->write("y"));
    expect(fatal(eq(all_of(**there, 1), std::string{"y"})));
    std::jthread writes {[&] { static_cast<void>((*there)->write(some(3'000'000))); }};
    std::this_thread::sleep_for(1500ms);
    const auto bytes = lies.came_there();    // questions alone
    expect(bytes < 2000) << bytes;
    (*there)->end();
}};

// A packet that was made without any key changes nothing, whatever names it bears.
UTest Quic__WhatNoKeyWasUsedForChangesNothing{"Quic.WhatNoKeyWasUsedForChangesNothing", [] {
    Net net_ {{}};
    std::mutex             lock;
    std::vector<std::byte> seen;      // the first packet the one that is come to sends: the names are in its head
    class Listens final : public Udp {
    public:
        Listens(std::unique_ptr<Udp> of, std::mutex& lock, std::vector<std::byte>& seen) : of_(std::move(of)), lock_(lock), seen_(seen) {}
        Endpoint here() const override { return of_->here(); }
        void send(const Endpoint& to, std::span<const std::byte> bytes) override {
            if (const std::scoped_lock held{lock_}; seen_.empty() && (bytes[0] & std::byte{0x80}) != std::byte{0}) seen_.assign(bytes.begin(), bytes.end());
            of_->send(to, bytes);
        }
        std::optional<std::size_t> receive(std::span<std::byte> into, Endpoint& from, std::chrono::nanoseconds most) override { return of_->receive(into, from, most); }
        void wake() override { of_->wake(); }
    private:
        std::unique_ptr<Udp>    of_;
        std::mutex&             lock_;
        std::vector<std::byte>& seen_;
    };
    std::atomic<Quic::Conn> on { 0 };
    std::vector<Way>        ways;
    Quic study {std::make_unique<Listens>(at(net_, kStudy), lock, seen), {.comes = [&](Way way, Quic::Conn one) { ways.push_back(std::move(way)), on = one; }, .other = {}, .silent = {}}};
    Quic lap {at(net_, kLap), {}};
    auto way = open_to(lap, kStudy, 10s);
    expect(fatal(way.has_value() && (*way)->write("x")));
    for (const auto until = Clock::now() + 5s; on == 0 && Clock::now() < until;) std::this_thread::sleep_for(5ms);
    std::vector<std::byte> forged;
    {
        const std::scoped_lock held{lock};
        const auto theirs = static_cast<std::size_t>(seen[5]), ours = static_cast<std::size_t>(seen[6 + theirs]);
        forged.assign(seen.begin(), seen.begin() + 5);
        forged[0] = std::byte{0xc0};
        forged.push_back(static_cast<std::byte>(ours));
        forged.insert(forged.end(), seen.begin() + static_cast<std::ptrdiff_t>(7 + theirs), seen.begin() + static_cast<std::ptrdiff_t>(7 + theirs + ours));
        forged.push_back(static_cast<std::byte>(theirs));
        forged.insert(forged.end(), seen.begin() + 6, seen.begin() + static_cast<std::ptrdiff_t>(6 + theirs));
        for (const int b : {0, 0x40, 32}) forged.push_back(static_cast<std::byte>(b));
        forged.resize(forged.size() + 32, std::byte{'x'});
    }
    auto stranger = net_.at(kOther);
    stranger->send(kStudy, forged);
    std::this_thread::sleep_for(100ms);
    const auto is = study.quality(on);
    expect(is && is->there == kLap);
    std::vector<std::byte> into(2000);
    Endpoint               from;
    expect(!stranger->receive(into, from, 300ms).has_value()) << "it is sent something";
}};

// Connections that were begun under addresses nobody is at do not keep others from coming.
UTest Quic__WhatIsBegunAndNeverMetMakesRoom{"Quic.WhatIsBegunAndNeverMetMakesRoom", [] {
    // What a connection begins with, one for each.
    class Keeps final : public Udp {
    public:
        explicit Keeps(std::map<Endpoint, std::vector<std::byte>>& into) : into_(into) {}
        Endpoint here() const override { return kOther; }
        void send(const Endpoint& to, std::span<const std::byte> bytes) override { into_.try_emplace(to, bytes.begin(), bytes.end()); }
        std::optional<std::size_t> receive(std::span<std::byte>, Endpoint&, std::chrono::nanoseconds most) override { return std::this_thread::sleep_for(std::min(most, std::chrono::nanoseconds{5ms})), std::nullopt; }
        void wake() override {}
    private:
        std::map<Endpoint, std::vector<std::byte>>& into_;
    };
    std::map<Endpoint, std::vector<std::byte>> begun;
    {
        Quic one {std::make_unique<Keeps>(begun), {}};
        for (int i = 0; i < 600; ++i) static_cast<void>(one.connect({net::address::v4(10, 8, static_cast<std::uint8_t>(i >> 8), static_cast<std::uint8_t>(i)), 9}, 0ms));
    }
    expect(fatal(begun.size() >= 600));
    Two two {{}, gives_back};
    for (const auto& [as, bytes] : begun) two.net.at(as)->send(kStudy, bytes);
    auto way = open_to(two.lap, kStudy, 5s);
    expect(fatal(way.has_value())) << (way ? "" : way.error());
    expect((*way)->write("there is room") && eq(all_of(**way, 13), std::string{"there is room"}));
}};

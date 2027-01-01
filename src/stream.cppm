// luban.oferry.stream: bytes between two programs, in both directions, whatever carries them; and what is read of them by
// lines and by counted bytes. All above this knows a way by these three operations only.
export module luban.oferry.stream;

import std;
import nlohmann.json;
export import luban.oself;

export namespace luban::oferry {

using oself::Json;
using std::chrono::milliseconds;

class Stream {
public:
    virtual ~Stream() = default;
    // What has come, at most `into`: 0 at the end, nothing where `most` passed before anything came.
    virtual std::optional<std::size_t> read(std::span<char> into, milliseconds most) = 0;
    virtual bool                       write(std::string_view bytes) = 0;    // all of it; not: it has ended
    virtual void                       end() = 0;                            // both directions, from any thread: whoever reads finds the end
    // The address this end has on the network it goes by, as text; empty: it has none there, or goes by none.
    virtual std::string                here() const { return {}; }
};
using Way = std::unique_ptr<Stream>;

// One that others hold as well, who may end it while it is read.
Way shared(std::shared_ptr<Stream> of);

// What a stream brings, taken by lines or by counted bytes; what came and was not taken stays. A thread for each direction.
class Lines {
public:
    explicit Lines(Way of) : of_(std::move(of)) {}

    enum class Why : std::uint8_t { none, ended, late, long_ };
    // Without its line feed; nothing: `why` says it. One that was late can be asked for again.
    std::optional<std::string> line(milliseconds most, std::size_t longest = std::size_t{1} << 20);
    std::optional<std::string> bytes(std::size_t n, milliseconds most);
    std::optional<Json>        object(milliseconds most);    // a line that is one
    // Whether what comes next is this, which is taken then; else nothing is.
    bool                       begins(std::string_view with, milliseconds most);
    Why                        why() const { return why_; }

    bool say(const Json& line);
    bool write(std::string_view bytes) { return of_->write(bytes); }
    void end() { of_->end(); }
    // The stream itself from its next byte on: what came already is read of it first.
    Way  rest();

private:
    bool more(std::chrono::steady_clock::time_point until);

    Way         of_;
    std::string came_;
    Why         why_ { Why::none };
};

// What another said, who may say anything: what is no `true` is none, and what is no text is empty. (`Json::value` ends the program where a
// member is there and of another kind.)
bool        is_so(const Json& said, const char* name);
std::string word_in(const Json& said, const char* name);

// The two ends of one inside a program.
std::pair<Way, Way> two_ends();
// What comes from each goes to the other, until one of them ends: both have ended then.
void join(Stream& one, Stream& other);

}  // namespace luban::oferry

module :private;

namespace luban::oferry {

namespace {

using Clock = std::chrono::steady_clock;

milliseconds left(Clock::time_point until) { return std::max(milliseconds{0}, std::chrono::ceil<milliseconds>(until - Clock::now())); }

class Rest final : public Stream {
public:
    Rest(std::string first, Way of) : first_(std::move(first)), of_(std::move(of)) {}
    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override {
        if (first_.empty()) return of_->read(into, most);
        const auto n = std::min(into.size(), first_.size());
        std::ranges::copy_n(first_.begin(), static_cast<std::ptrdiff_t>(n), into.begin());
        first_.erase(0, n);
        return n;
    }
    bool write(std::string_view bytes) override { return of_->write(bytes); }
    void end() override { of_->end(); }

private:
    std::string first_;
    Way         of_;
};

class Shared final : public Stream {
public:
    explicit Shared(std::shared_ptr<Stream> of) : of_(std::move(of)) {}
    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override { return of_->read(into, most); }
    bool write(std::string_view bytes) override { return of_->write(bytes); }
    void end() override { of_->end(); }
    std::string here() const override { return of_->here(); }

private:
    std::shared_ptr<Stream> of_;
};

// One direction: whoever writes waits where nobody reads, as it does with a connection.
struct Pipe {
    static constexpr std::size_t kHolds = std::size_t{1} << 18;
    std::mutex              lock;
    std::condition_variable changed;
    std::string             bytes;
    bool                    ended { false };

    void end() {
        const std::scoped_lock held{lock};
        ended = true;
        changed.notify_all();
    }
};

class End final : public Stream {
public:
    End(std::shared_ptr<Pipe> in, std::shared_ptr<Pipe> out) : in_(std::move(in)), out_(std::move(out)) {}
    ~End() override { finish(); }
    std::optional<std::size_t> read(std::span<char> into, milliseconds most) override {
        std::unique_lock held{in_->lock};
        if (!in_->changed.wait_for(held, most, [&] { return !in_->bytes.empty() || in_->ended; })) return std::nullopt;
        const auto n = std::min(into.size(), in_->bytes.size());
        std::ranges::copy_n(in_->bytes.begin(), static_cast<std::ptrdiff_t>(n), into.begin());
        in_->bytes.erase(0, n);
        in_->changed.notify_all();
        return n;
    }
    bool write(std::string_view bytes) override {
        while (!bytes.empty()) {
            std::unique_lock held{out_->lock};
            out_->changed.wait(held, [&] { return out_->ended || out_->bytes.size() < Pipe::kHolds; });
            if (out_->ended) return false;
            const auto part = bytes.substr(0, Pipe::kHolds - out_->bytes.size());
            out_->bytes += part;
            bytes.remove_prefix(part.size());
            out_->changed.notify_all();
        }
        return true;
    }
    void end() override { finish(); }

private:
    void finish() {
        in_->end();
        out_->end();
    }
    std::shared_ptr<Pipe> in_, out_;
};

}  // namespace

bool Lines::more(Clock::time_point until) {
    std::array<char, 16384> piece;
    const auto n = of_->read(piece, left(until));
    if (n && *n > 0) {
        came_.append(piece.data(), *n);
        return true;
    }
    why_ = n ? Why::ended : Why::late;
    return false;
}

std::optional<std::string> Lines::line(milliseconds most, std::size_t longest) {
    const auto until = Clock::now() + most;
    for (std::size_t from = 0;;) {
        if (const auto at = came_.find('\n', from); at != came_.npos) {
            auto out = came_.substr(0, at);
            came_.erase(0, at + 1);
            return out;
        }
        from = came_.size();
        if (from > longest) {
            why_ = Why::long_;
            return std::nullopt;
        }
        if (!more(until)) return std::nullopt;
    }
}

std::optional<std::string> Lines::bytes(std::size_t n, milliseconds most) {
    for (const auto until = Clock::now() + most; came_.size() < n;)
        if (!more(until)) return std::nullopt;
    auto out = came_.substr(0, n);
    came_.erase(0, n);
    return out;
}

bool Lines::begins(std::string_view with, milliseconds most) {
    for (const auto until = Clock::now() + most; came_.size() < with.size() && with.starts_with(came_);)
        if (!more(until)) return false;
    if (!came_.starts_with(with)) return false;
    came_.erase(0, with.size());
    return true;
}

std::optional<Json> Lines::object(milliseconds most) {
    const auto text = line(most);
    if (!text) return std::nullopt;
    auto read = oself::read_object(*text);
    if (read.is_object()) return read;
    why_ = Why::ended;    // whoever says something else is not listened to
    return std::nullopt;
}

bool is_so(const Json& said, const char* name) {
    const auto it = said.is_object() ? said.find(name) : said.end();
    return it != said.end() && it->is_boolean() && it->get<bool>();
}
std::string word_in(const Json& said, const char* name) { return said.is_object() ? oself::text_in(said, name).value_or("") : std::string{}; }

bool Lines::say(const Json& line) { return of_->write(line.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n"); }

Way Lines::rest() { return came_.empty() ? std::move(of_) : std::make_unique<Rest>(std::exchange(came_, {}), std::move(of_)); }

Way shared(std::shared_ptr<Stream> of) { return std::make_unique<Shared>(std::move(of)); }

std::pair<Way, Way> two_ends() {
    auto there = std::make_shared<Pipe>(), back = std::make_shared<Pipe>();
    return {std::make_unique<End>(back, there), std::make_unique<End>(there, back)};
}

void join(Stream& one, Stream& other) {
    const auto carries = [](Stream& from, Stream& to) {
        std::vector<char> piece(65536);
        for (;;) {
            const auto n = from.read(piece, std::chrono::hours{1});
            if (!n) continue;
            if (*n == 0 || !to.write(std::string_view{piece.data(), *n})) break;
        }
        from.end();
        to.end();
    };
    const std::jthread back{[&] { carries(other, one); }};
    carries(one, other);
}

}  // namespace luban::oferry

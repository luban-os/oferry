// luban.oferry.letters: what is sealed to one name and carried by others (openferry 4), and the letters a node keeps until
// they are fetched (8.4): files beneath one directory, held within one bound.
export module luban.oferry.letters;

import std;
export import luban.oferry.path;

export namespace luban::oferry {

struct Letter {
    std::string   to;
    std::int64_t  until { 0 };
    std::string   key;      // which `seal` key it is sealed with
    std::uint64_t size { 0 };
    std::string   bytes;    // of one that is here whole

    Json          line() const;
    Json          line_at(std::int64_t now) const;    // as another node is told it: nobody takes one that is to be kept for longer than others
    std::string   digest() const { return oself::sha256(bytes); }
};
// The line of one: who it is to, and how many bytes follow.
Result<Letter> read_letter(std::string_view line, std::int64_t now);

// A key to seal to: the secret is its subject's, who has another every few days (3.1).
struct SealKey {
    Bytes32     secret {};
    std::string key;
};
SealKey                    new_seal_key();
// `text` of openself: the card of whoever writes, and what they say. Nothing where it is too long, or `key` is none.
std::optional<Letter>      seal(std::string_view text, std::string_view to, std::string_view key, std::int64_t until);
std::optional<std::string> open(const Letter& letter, const SealKey& with);

// Letters that wait for somebody.
class Post {
public:
    Post(std::filesystem::path root, std::size_t most, std::uint64_t room);

    enum class Took : std::uint8_t { anew, again, full };
    // `from`: the neighbour that brought it.
    Took                     put(const Letter& letter, std::string_view from, std::int64_t now);
    std::vector<Letter>      to(std::string_view name, std::size_t most, std::int64_t now) const;    // those that came first
    std::vector<std::string> names() const;
    std::vector<std::string> digests(std::string_view name) const;
    std::optional<Letter>    one(std::string_view name, std::string_view digest, std::int64_t now) const { return read(file(name, digest), now); }
    std::string              from(std::string_view name, std::string_view digest) const;    // the neighbour that brought it
    bool                     holds(std::string_view name, std::string_view digest) const { return kept_.holds(std::format("{}/{}", name, digest)); }
    void                     drop(std::string_view name, std::string_view digest);
    // Those whose time is over: gone, and told.
    std::vector<Letter>      forget_old(std::int64_t now);
    std::size_t              size() const { return kept_.size(); }

private:
    struct One {
        std::string  digest, from;
        std::int64_t until { 0 };
    };
    std::filesystem::path file(std::string_view name, std::string_view digest) const { return root_ / name / digest; }
    std::optional<Letter> read(const std::filesystem::path& file, std::int64_t now) const;
    void                  forget(std::string_view key);

    std::filesystem::path                                 root_;
    oself::Shares                                         kept_;    // `<name>/<digest>`
    std::map<std::string, std::vector<One>, std::less<>> by_;      // by name, in the order they came
};

}  // namespace luban::oferry

module :private;

import mcpplibs.mwrap.libsodium;
import mcpplibs.os.fs;

namespace luban::oferry {

namespace {

namespace sodium = mcpplibs::mwrap::libsodium::macros;

const unsigned char* raw(std::string_view text) { return reinterpret_cast<const unsigned char*>(text.data()); }
unsigned char*       raw(std::string& text) { return reinterpret_cast<unsigned char*>(text.data()); }

std::optional<std::string> file_text(const std::filesystem::path& file) {
    std::ifstream in {file, std::ios::binary};
    if (!in) return std::nullopt;
    return std::string{std::istreambuf_iterator<char>(in), {}};
}

}  // namespace

Json Letter::line() const { return {{"v", openferry::version}, {"to", to}, {"until", until}, {"key", key}, {"size", size}}; }

Json Letter::line_at(std::int64_t now) const {
    auto out     = line();
    out["until"] = std::min<std::int64_t>(until, now + openferry::kept.count());
    return out;
}

Result<Letter> read_letter(std::string_view line, std::int64_t now) {
    const auto is = oself::read_object(line);
    if (!is.is_object()) return std::unexpected(Fault::malformed);
    const auto v = oself::text_in(is, "v"), to = oself::text_in(is, "to"), key = oself::text_in(is, "key");
    const auto until = oself::number_in(is, "until"), size = oself::number_in(is, "size");
    if (v && *v != openferry::version) return std::unexpected(Fault::version);
    if (!v || !to || !key || !until || !size || *size == 0 || !openself::is_name(*to) || !openself::is_digest(*key)) return std::unexpected(Fault::malformed);
    if (std::cmp_greater(*size, openferry::largest)) return std::unexpected(Fault::size);
    if (*until + openferry::apart.count() < now) return std::unexpected(Fault::ended);
    if (*until - openferry::apart.count() > now + openferry::kept.count()) return std::unexpected(Fault::late);
    return Letter{.to = *to, .until = *until, .key = *key, .size = static_cast<std::uint64_t>(*size), .bytes = {}};
}

SealKey new_seal_key() {
    oself::ready();
    SealKey out;
    Bytes32 key {};
    crypto_box_keypair(key.data(), out.secret.data());
    out.key = oself::hex(key);
    return out;
}

std::optional<Letter> seal(std::string_view text, std::string_view to, std::string_view key, std::int64_t until) {
    oself::ready();
    const auto  is = oself::bytes32(key);
    std::string bytes(text.size() + sodium::crypto_box_SEALBYTES, '\0');
    if (!is || bytes.size() > openferry::largest || crypto_box_seal(raw(bytes), raw(text), text.size(), is->data()) != 0) return std::nullopt;
    return Letter{.to = std::string{to}, .until = until, .key = std::string{key}, .size = bytes.size(), .bytes = std::move(bytes)};
}

std::optional<std::string> open(const Letter& letter, const SealKey& with) {
    oself::ready();
    const auto key = oself::bytes32(with.key);
    if (!key || letter.key != with.key || letter.bytes.size() < sodium::crypto_box_SEALBYTES) return std::nullopt;
    std::string out(letter.bytes.size() - sodium::crypto_box_SEALBYTES, '\0');
    if (crypto_box_seal_open(raw(out), raw(letter.bytes), letter.bytes.size(), key->data(), with.secret.data()) != 0) return std::nullopt;
    return out;
}

// A file is the line of the letter, with the neighbour it came by and when, and its bytes.
Post::Post(std::filesystem::path root, std::size_t most, std::uint64_t room) : root_(std::move(root)), kept_(most, room) {
    struct Found {
        std::string  name;
        One          one;
        std::int64_t came { 0 };
        std::uint64_t size { 0 };
    };
    std::vector<Found> all;
    std::error_code    ec;
    for (const auto& name : std::filesystem::directory_iterator{root_, ec})
        for (const auto& at : std::filesystem::directory_iterator{name.path(), ec}) {
            std::ifstream in {at.path(), std::ios::binary};
            std::string   line;
            std::getline(in, line);
            const auto is = oself::read_object(line);
            const auto until = is.is_object() ? oself::number_in(is, "until") : std::nullopt, came = is.is_object() ? oself::number_in(is, "came") : std::nullopt;
            if (!until || !came) {    // it was not written to its end
                in.close();
                std::filesystem::remove(at.path(), ec);
                continue;
            }
            all.push_back({name.path().filename().string(), {at.path().filename().string(), oself::text_in(is, "from").value_or(""), *until}, *came, std::filesystem::file_size(at.path(), ec)});
        }
    std::ranges::stable_sort(all, {}, &Found::came);
    for (auto& one : all) {
        static_cast<void>(kept_.put(std::format("{}/{}", one.name, one.one.digest), one.one.from, one.size));
        by_[one.name].push_back(std::move(one.one));
    }
}

void Post::forget(std::string_view key) {
    const auto at = key.find('/');
    drop(key.substr(0, at), key.substr(at + 1));
}

Post::Took Post::put(const Letter& letter, std::string_view from, std::int64_t now) {
    const auto digest = letter.digest();
    if (holds(letter.to, digest)) return Took::again;
    auto line    = letter.line();
    line["from"] = from;
    line["came"] = now;
    const auto to   = file(letter.to, digest);
    const auto text = line.dump() + "\n" + letter.bytes, key = std::format("{}/{}", letter.to, digest);
    auto gone = kept_.put(key, std::string{from}, text.size());
    if (std::ranges::contains(gone, key)) {    // whoever brought it has its share, and room is made for nobody by it
        std::erase(gone, key);
        for (const auto& one : gone) forget(one);
        return Took::full;
    }
    // Whoever brought it forgets it on this word: it is here after the power was gone (6.1).
    std::error_code ec;
    const bool      anew = std::filesystem::create_directories(to.parent_path(), ec);
    if (!mcpplibs::os::fs::write_atomic(to, text) || !mcpplibs::os::fs::sync(to.parent_path()) || (anew && !mcpplibs::os::fs::sync(root_))) {
        std::filesystem::remove(to, ec);
        kept_.drop(key);
        return Took::full;
    }
    by_[letter.to].push_back({digest, std::string{from}, letter.until});
    for (const auto& one : gone) forget(one);
    return Took::anew;
}

std::optional<Letter> Post::read(const std::filesystem::path& at, std::int64_t now) const {
    const auto text = file_text(at);
    const auto end  = text ? text->find('\n') : std::string::npos;
    if (end == std::string::npos) return std::nullopt;
    const auto line   = std::string_view{*text}.substr(0, end);
    auto       letter = read_letter(line, now);
    // It was good when it came: one of the two times is wrong, and nobody knows which. What it says of itself stays as it is here.
    if (!letter && letter.error() == Fault::late) letter = read_letter(line, oself::number_in(oself::read_object(line), "until").value_or(0));
    if (!letter) return std::nullopt;
    letter->bytes = text->substr(end + 1);
    return letter->bytes.size() == letter->size ? std::optional{std::move(*letter)} : std::nullopt;
}

std::vector<Letter> Post::to(std::string_view name, std::size_t most, std::int64_t now) const {
    std::vector<Letter> out;
    if (const auto it = by_.find(name); it != by_.end())
        for (const auto& one : it->second) {
            if (out.size() == most) break;
            if (auto letter = read(file(name, one.digest), now)) out.push_back(std::move(*letter));
        }
    return out;
}

std::vector<std::string> Post::names() const { return by_ | std::views::keys | std::ranges::to<std::vector<std::string>>(); }

std::vector<std::string> Post::digests(std::string_view name) const {
    const auto it = by_.find(name);
    return it == by_.end() ? std::vector<std::string>{} : it->second | std::views::transform(&One::digest) | std::ranges::to<std::vector<std::string>>();
}

std::string Post::from(std::string_view name, std::string_view digest) const {
    if (const auto it = by_.find(name); it != by_.end())
        if (const auto one = std::ranges::find(it->second, digest, &One::digest); one != it->second.end()) return one->from;
    return {};
}

void Post::drop(std::string_view name, std::string_view digest) {
    const auto it = by_.find(name);
    if (it == by_.end() || std::erase_if(it->second, [&](const One& one) { return one.digest == digest; }) == 0) return;
    std::error_code ec;
    std::filesystem::remove(file(name, digest), ec);
    kept_.drop(std::format("{}/{}", name, digest));
    if (!it->second.empty()) return;
    std::filesystem::remove(root_ / name, ec);
    by_.erase(it);
}

std::vector<Letter> Post::forget_old(std::int64_t now) {
    std::vector<Letter> out;
    for (const auto& name : names())
        for (const auto one : std::vector{by_.at(name)}) {
            if (one.until > now) continue;
            out.push_back(read(file(name, one.digest), one.until).value_or(Letter{.to = name, .until = one.until}));
            drop(name, one.digest);
        }
    return out;
}

}  // namespace luban::oferry

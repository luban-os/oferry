// luban.oferry.contacts: whom a node knows (openferry 8): the cards of those it works with, a bounded number of them, and
// forgotten when nothing passed for long; what a card says of reaching its subject (3), and the way a letter to it takes (9).
export module luban.oferry.contacts;

import std;
export import luban.oferry.path;

export namespace luban::oferry {

struct At {
    std::string by, to;
};
struct Reach {
    std::string              key;      // what a letter is sealed with; empty: that has ended
    std::int64_t             until { 0 };
    std::vector<std::string> inbox;    // the nodes that take letters for it
    std::vector<At>          at;       // of a node: in the order they are tried, those that are not known here as well
};
// By the body of a card that is good; `closed`: nobody writes to its subject.
Result<Reach> read_reach(const Json& body, std::int64_t now);

// The nodes a letter is offered to, in this order. `home`: the receiver's own; `own`: of one's own domain, those that take
// letters for those outside.
std::vector<std::string> way(std::string_view self, std::string_view home, std::span<const std::string> inbox, std::span<const std::string> own);

struct Silence {
    std::string  name;
    std::int64_t silent { 0 };      // for how long, of the time in which the node was there
    bool         keeps { false };
};
// Those a node forgets that keeps `most`.
std::vector<std::string> forgets(std::span<const Silence> known, std::size_t most, milliseconds silent = openferry::silent);

class Contacts {
public:
    // Kept beneath `root`; empty: by nobody. `given`: so many cards that others gave unasked, shared by who gave them. `silent`: whom
    // nothing passed with for longer is forgotten.
    Contacts(std::filesystem::path root, std::size_t most, std::size_t given, milliseconds silent = openferry::silent);
    ~Contacts();

    // A card. `by`: the neighbour that gave it unasked; empty: it was asked for, or its subject showed it.
    std::expected<oself::Known::Took, openself::Fault> take(std::string_view card, std::int64_t now, std::string_view by = {});
    std::optional<oself::Known>                        find(std::string_view name) const;
    // Something did, between them. `to`: it went to them, and so their card is not one that nobody asked for.
    void                                               passed(std::string_view name, bool to = true);
    void                                               keep(std::string_view name, bool keeps);    // it is never forgotten
    // Where a node was found that did not say so in its card: on a link, or where a person said. It is tried there after a start as well.
    void                                               found(std::string_view name, const std::string& at);
    std::string                                        where(std::string_view name) const;
    void                                               keep_only(const std::set<std::string, std::less<>>& names);    // these, and no others
    std::vector<std::string>                           nodes(std::size_t most) const;              // the one something passed with last first
    std::size_t                                        size() const;

    // The node was there for so long more. Then whoever was silent for too long goes; they are told.
    std::vector<std::string>                           lived(milliseconds more);
    void                                               save();

private:
    struct One {
        oself::Known known;
        std::int64_t last { 0 };    // of the node's own time
        bool         keeps { false }, changed { false };
        std::string  by, at;
    };
    std::vector<std::string> make_room();
    void                     forget(const std::string& name);
    void                     write(One& one);

    std::filesystem::path                    root_;
    std::size_t                              most_;
    milliseconds                             silent_;
    mutable std::mutex                       lock_;
    std::map<std::string, One, std::less<>> known_;
    oself::Shares                            given_;
    std::int64_t                             lived_ { 0 };
};

}  // namespace luban::oferry

module :private;

import luban.oferry.tcp;
import mcpplibs.os.fs;

namespace luban::oferry {

namespace {

// For how long the node was there; and beneath that a line for each it knows: its name, and when something passed with it last. That
// changes with every word, and what is lost of it with the power is no loss. It is no name of a subject.
constexpr std::string_view kLived = "lived";

// `lasting`: it is there after the power was gone.
bool put_file(const std::filesystem::path& file, std::string_view text, bool lasting = false) {
    std::error_code ec;
    const bool      anew = std::filesystem::create_directories(file.parent_path(), ec);
    if (lasting) {
        const auto in = file.parent_path();
        return mcpplibs::os::fs::write_atomic(file, text) && mcpplibs::os::fs::sync(in) && (!anew || mcpplibs::os::fs::sync(in.parent_path()));
    }
    auto half = file;
    half += ".new";
    {
        std::ofstream out {half, std::ios::binary | std::ios::trunc};
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        if (!out.flush()) return false;
    }
    std::filesystem::rename(half, file, ec);
    return !ec;
}

std::string file_text(const std::filesystem::path& file) {
    std::ifstream in {file, std::ios::binary};
    return {std::istreambuf_iterator<char>(in), {}};
}

}  // namespace

Result<Reach> read_reach(const Json& body, std::int64_t now) {
    const auto bad  = std::unexpected(Fault::malformed);
    const auto seal = body.find("seal");
    if (seal == body.end()) return std::unexpected(Fault::closed);
    if (!seal->is_object()) return bad;
    const auto key = oself::text_in(*seal, "key");
    const auto until = oself::number_in(*seal, "until");
    if (!key || !until || !openself::is_digest(*key)) return bad;
    Reach out {.key = *until + openferry::apart.count() < now ? std::string{} : *key, .until = *until, .inbox = {}, .at = {}};
    if (const auto it = body.find("inbox"); it != body.end()) {
        if (!it->is_array()) return bad;
        for (const auto& name : *it) {
            if (!name.is_string() || !openself::is_name(name.get<std::string>())) return bad;
            out.inbox.push_back(name.get<std::string>());
        }
    }
    if (const auto it = body.find("at"); it != body.end()) {
        if (!it->is_array()) return bad;
        for (const auto& one : *it) {
            const auto by = one.is_object() ? oself::text_in(one, "by") : std::nullopt, to = one.is_object() ? oself::text_in(one, "to") : std::nullopt;
            if (!by || (*by == "tcp" && (!to || !place_in(*to)))) return bad;
            if (to) out.at.push_back({*by, *to});
        }
    }
    return out;
}

std::vector<std::string> way(std::string_view self, std::string_view home, std::span<const std::string> inbox, std::span<const std::string> own) {
    std::vector<std::string> out;
    const auto add = [&](std::string_view one) {
        if (!one.empty() && one != self && !std::ranges::contains(out, one)) out.emplace_back(one);
    };
    add(home);
    std::ranges::for_each(inbox, add);
    std::ranges::for_each(own, add);
    return out;
}

std::vector<std::string> forgets(std::span<const Silence> known, std::size_t most, milliseconds silent) {
    std::vector<const Silence*> goes;
    for (const auto& one : known)
        if (!one.keeps) goes.push_back(&one);
    std::ranges::sort(goes, [](const Silence* a, const Silence* b) { return std::tie(a->silent, a->name) > std::tie(b->silent, b->name); });
    std::vector<std::string> out;
    for (const auto* one : goes) {
        if (one->silent <= silent.count() && known.size() - out.size() <= most) break;
        out.push_back(one->name);
    }
    return out;
}

Contacts::Contacts(std::filesystem::path root, std::size_t most, std::size_t given, milliseconds silent) : root_(std::move(root)), most_(most), silent_(silent), given_(given) {
    if (root_.empty()) return;
    std::error_code ec;
    std::map<std::string, std::int64_t, std::less<>> lasts;
    std::istringstream seen {file_text(root_ / kLived)};
    seen >> lived_;
    for (std::pair<std::string, std::int64_t> one; seen >> one.first >> one.second;) lasts.insert(one);
    for (const auto& at : std::filesystem::directory_iterator{root_, ec}) {
        const auto name = at.path().filename().string();
        if (!openself::is_name(name)) continue;
        const auto text = file_text(at.path());
        const auto end  = text.find('\n');
        const auto head = end == text.npos ? Json{} : oself::read_object(std::string_view{text}.substr(0, end));
        auto       is   = head.is_object() ? oself::Known::read(std::string_view{text}.substr(end + 1)) : std::nullopt;
        if (!is || is->name() != name) continue;
        One one {.known = std::move(*is), .last = head.value("last", std::int64_t{0}), .keeps = head.value("keeps", false), .by = head.value("by", std::string{}), .at = head.value("at", std::string{})};
        if (const auto last = lasts.find(name); last != lasts.end()) one.last = std::max(one.last, last->second);
        lived_ = std::max(lived_, one.last);
        if (!one.by.empty()) static_cast<void>(given_.put(name, one.by));
        known_.emplace(name, std::move(one));
    }
}

Contacts::~Contacts() { save(); }

// What others told of others can be had again; every other card is there after the power was gone, each time its file is written.
void Contacts::write(One& one) {
    one.changed = false;
    if (root_.empty()) return;
    Json head {{"last", one.last}, {"keeps", one.keeps}, {"by", one.by}};
    if (!one.at.empty()) head["at"] = one.at;
    one.changed = !put_file(root_ / one.known.name(), head.dump() + "\n" + one.known.text(), one.by.empty());
}

void Contacts::save() {
    const std::scoped_lock held{lock_};
    if (root_.empty() || (known_.empty() && lived_ == 0)) return;
    auto text = std::format("{}\n", lived_);
    for (auto& [name, one] : known_) {
        if (one.changed) write(one);
        std::format_to(std::back_inserter(text), "{} {}\n", name, one.last);
    }
    static_cast<void>(put_file(root_ / kLived, text));
}

void Contacts::forget(const std::string& name) {
    given_.drop(name);
    known_.erase(name);
    std::error_code ec;
    if (!root_.empty()) std::filesystem::remove(root_ / name, ec);
}

std::expected<oself::Known::Took, openself::Fault> Contacts::take(std::string_view card, std::int64_t now, std::string_view by) {
    auto is = oself::read_card(card, now);
    if (!is) return std::unexpected(is.error());
    const std::scoped_lock held{lock_};
    if (const auto it = known_.find(is->name()); it != known_.end()) {
        const auto took = it->second.known.take(card, now);
        if (by.empty() && !std::exchange(it->second.by, {}).empty()) {
            given_.drop(it->first);
            it->second.changed = true;
        }
        if (!took || *took == oself::Known::Took::anew) write(it->second);    // a split is kept as well
        return took;
    }
    const auto name = is->name();
    if (!by.empty())
        for (const auto& gone : given_.put(name, std::string{by})) {
            if (gone == name) return oself::Known::Took::older;    // whoever gave it has given as many as are taken
            forget(gone);
        }
    auto& one = known_.emplace(name, One{.known = oself::Known{std::move(*is)}, .last = lived_, .by = std::string{by}}).first->second;
    write(one);
    static_cast<void>(make_room());
    return oself::Known::Took::anew;
}

std::optional<oself::Known> Contacts::find(std::string_view name) const {
    const std::scoped_lock held{lock_};
    const auto it = known_.find(name);
    return it == known_.end() ? std::nullopt : std::optional{it->second.known};
}

void Contacts::passed(std::string_view name, bool to) {
    const std::scoped_lock held{lock_};
    const auto it = known_.find(name);
    if (it == known_.end()) return;
    it->second.last = lived_;
    if (!to || std::exchange(it->second.by, {}).empty()) return;
    given_.drop(name);
    it->second.changed = true;
}

void Contacts::keep(std::string_view name, bool keeps) {
    const std::scoped_lock held{lock_};
    const auto it = known_.find(name);
    if (it == known_.end() || std::exchange(it->second.keeps, keeps) == keeps) return;
    write(it->second);
}

void Contacts::found(std::string_view name, const std::string& at) {
    const std::scoped_lock held{lock_};
    const auto it = known_.find(name);
    if (it == known_.end() || std::exchange(it->second.at, at) == at) return;
    write(it->second);
}

std::string Contacts::where(std::string_view name) const {
    const std::scoped_lock held{lock_};
    const auto it = known_.find(name);
    return it == known_.end() ? std::string{} : it->second.at;
}

std::vector<std::string> Contacts::nodes(std::size_t most) const {
    const std::scoped_lock held{lock_};
    std::vector<std::pair<std::int64_t, std::string>> all;
    for (const auto& [name, one] : known_)
        if (one.known.card().keys.subject() == openself::Subject::node && one.by.empty()) all.emplace_back(-one.last, name);
    std::ranges::sort(all);
    return all | std::views::take(most) | std::views::values | std::ranges::to<std::vector<std::string>>();
}

std::size_t Contacts::size() const {
    const std::scoped_lock held{lock_};
    return known_.size();
}

void Contacts::keep_only(const std::set<std::string, std::less<>>& names) {
    const std::scoped_lock held{lock_};
    for (auto& [name, one] : known_)
        if (const bool keeps = names.contains(name); std::exchange(one.keeps, keeps) != keeps) write(one);
}

std::vector<std::string> Contacts::make_room() {
    std::vector<Silence> all;
    for (const auto& [name, one] : known_) all.push_back({name, lived_ - one.last, one.keeps});
    auto gone = forgets(all, most_, silent_);
    for (const auto& name : gone) forget(name);
    return gone;
}

std::vector<std::string> Contacts::lived(milliseconds more) {
    const std::scoped_lock held{lock_};
    lived_ += more.count();
    return make_room();
}

}  // namespace luban::oferry

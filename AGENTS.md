# AGENTS.md

`luban-os/oferry` implements [openferry](https://github.com/openlifa/openferry) and nothing else ([README.md](README.md)).

- **It holds no key.** Who signs, who opens a letter and what is let is behind `System`; whoever takes over this program
  has the cards it knows and letters it cannot read.
- **What strangers bring has a bound that is theirs** (`Shares` of oself): paths, letters, cards, questions passed on.
- **Another way of reaching somebody by a card is another `Maker`.** Datagrams are the ferry's own: no other module knows what a stream is made of.
- **Nothing is sent before one knows to whom**: who opens a path checks the other before it says who it is.
- A rule of the format is changed in openferry first, with its vectors, and then here.
- One way only: `stream` < `path`, `tcp`, `link`; `udp` < `tcp`, `quic`, `stun` < `punch`; `path` < `contacts`, `letters` < `ferry`.

## Code

- C++23 modules, `import std;`. **A module is one `.cppm`**: the exported interface first, then `module :private;` with
  every implementation. Before the fragment: no preprocessor directive, unnamed namespace, namespace-scope `static` or
  using directive. No platform code.
- What can fail returns `std::expected`. What decides is a function of what it is given, time as well: `way`, `forgets`,
  `proves`, `read_reach`, `hears`.
- Types are `PascalCase`, functions and variables `snake_case`, constants `kName`, members end in `_`. A comment states
  why, not what the next line does.
- Dependencies are the standards and general libraries `tools/allowed.txt` lists; a C library comes by `mcpplibs.mwrap`.

## Tests, documents, changes

- Tests are mcpplibs.mtest programs (`tests/unit`); a case names the requirement of `tests/ledgers/` it meets with
  `clause{"ID"}`. One image for each processor is built once and runs on Linux, macOS and Windows.
- The README has at most 50 lines, and states what is implemented.
- Every change is a pull request; commits are `<type>: <description>`, English, without attribution lines.
  `python3 -I tools/lint.py` checks what can be checked; the file is the same in the repositories of luban-os.

# oferry

How what one says gets to somebody whose name one knows: letters that wait until they are fetched, paths between two nodes, and whom a node knows.
[openferry 0.2](https://github.com/openlifa/openferry) as one C++23 library. Datagrams and direct ways: [docs/transport.md](docs/transport.md).

[![CI](https://github.com/luban-os/oferry/actions/workflows/ci.yml/badge.svg)](https://github.com/luban-os/oferry/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

```cpp
import luban.oferry;
namespace oferry = luban::oferry;

oferry::Ferry node{directory, system, std::move(makers)};    // `system` signs, opens letters, and says what is let
auto door = oferry::Door::open("[::]:7411", [&](oferry::Way way) { node.came(std::move(way)); });
node.datagrams(std::move(*oferry::udp({.port = (*door)->port()})), true);    // direct ways between nodes behind routers
node.ask(name);                                              // the newest card of somebody, by way of those one knows
node.send(letter);                                           // sealed already; it goes until somebody took it or it ended
node.open(other, openferry::For::bus);                       // a path; one over a relay goes on directly where the two can
```

| Module | What it answers |
|---|---|
| `luban.oferry.stream`, `.tcp` | bytes both ways; how a way to an address is made: another kind is another `Maker` |
| `luban.oferry.udp`, `.quic` | datagrams at a port, and streams over them: QUIC of ngtcp2 with the handshake of openferry 5.8 |
| `luban.oferry.stun`, `.punch` | where others see a node, and a direct way between two that are each behind a router |
| `luban.oferry.path` | who is at the other end, proved: Noise XX with the card of each inside; it can go on over another stream |
| `luban.oferry.letters` | sealing and opening; the letters that are kept for others, in one bound that is shared by who brings them |
| `luban.oferry.contacts` | whom a node knows and whom it forgets; the way of a letter |
| `luban.oferry.link` | one's own on a link, by 48 bytes nobody else can tell from any other |
| `luban.oferry.ferry` | the node: what others ask it, what waits to go, what waits for it elsewhere, and how each node is reached |

## What it is not

- It holds no key and opens no letter: it reads the bytes of strangers, and whoever signs is another program.
- It finds nobody one has not met, by oneself or through those one knows.
- It judges nobody: who may wake whom, and who is related to whom, is the system's to say.

## Build and test

```bash
xlings install                          # the tools of xlings.toml
mcpp test                               # natively
mcpp test --target x86_64-openkal       # the same tests as an ok image
```

[AGENTS.md](AGENTS.md) has the rules of the repository.

## License

Apache-2.0.

# Paths over datagrams

Where no TCP connection can be made, two nodes carry their paths over datagrams (openferry 5.8 to 5.11). A path that was
opened through a relay goes on over the direct connection when there is one, message by message, and the relay sees it end.
A system turns this on with `Ferry::datagrams`; `System::shows` says who may learn where the node is (its domain, where
nothing else is said), and `Ferry::stands().reaches` how each node is reached now.

## Which transport

Over a simulated line of 40 ms round trip, 1 % loss and 20 Mbit/s in each direction, a key was typed every 50 ms while a
file was echoed beside it, for 30 s; release build, one run each. The prototype is not part of this repository.

| transport | a key and its echo, ms: half, 99 of 100, longest | the file, MB/s each way | sent, MB |
|---|---|---|---|
| **QUIC (ngtcp2, CUBIC), a stream for each** | **46, 102, 119** | **0.32** | **26** |
| QUIC (ngtcp2, BBR), a stream for each | 214, 2067, 2067 | 0.89 | 105 |
| one ordered stream for both, as over one TCP connection | 1901, 2985, 2985 | 0.36 | 27 |
| KCP with its congestion control, a conversation for each | 40, 98, 156 | 0.14 | 12 |
| KCP without congestion control | 40, 360, 8338 | 0.04 | 41 |

QUIC with CUBIC is used: typing waits no longer than with KCP, the file gets more than twice as much, and streams, flow
control and a change of address come with it. At 1 % random loss a loss-based control leaves most of the line unused.

## What it costs

| on one x86_64 computer, release build | |
|---|---|
| over the system's datagrams on loopback, one stream one way | 110 to 250 MB/s, by what else the computer runs (TCP: several GB/s) |
| processor time for that | 5 to 11 s per GB at each end; 1,200 bytes and a system call for each datagram |
| added to an ok image of a node | 0.53 MB (2.65 MB to 3.18 MB) |

## Which routers a direct way passes

Tried in a simulated network (`tests/support`). With real routers once (2027-01-01): a computer behind a home's router, which leaves by one port to
everybody, and a hosted machine behind a cloud's found one another by the checks of 5.10, within five seconds, and datagrams went both ways at
the 250 ms the two are apart. The address each is seen at came from public STUN servers there, as no third node took part.

| the routers of the two | direct |
|---|---|
| each leaves by one port to everybody, whatever it lets in | yes |
| one takes another port for each destination, the other lets in from any port of an address it sent to | yes |
| one takes another port for each, the other lets in only from the port it sent to | no, it stays relayed |
| both take another port for each destination | no, it stays relayed |
| one router for both, which does not lead its own address back in | no by that address; on one link they find each other without it (openferry 10) |
| IPv6 behind a firewall | yes |
| a router forgets its mappings while a path is open | yes, sought again after 8 s of silence |

Only a path that whoever opened it had through a relay goes on; one over TCP stays. A direct connection that is lost, and
not found again within 30 s, ends what went over it, as a lost TCP connection does.

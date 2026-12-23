# ADR-0005: Bootstrap multiaddresses and portable network defaults

- **Status:** Proposed
- **Date:** 2026-09-15
- **Decision owners:** Engineering team
- **Reviewers:** Pending human engineering review
- **Supersedes:** none
- **Superseded by:** none
- **Related:** ADR-0004; browser-sdk ADR-0002

## Context

Native release bootstrap configuration contains socket addresses. Browsers need
WebRTC Direct multiaddresses with certificate and peer identity pins. Mainnet
WebRTC seeds are not yet available, but their distribution and selection should
be ready before deployment.

## Decision Drivers

- Preserve transport and identity information in bootstrap configuration.
- Share payment defaults with evmlib and expose them through WASM.
- Allow WebRTC seed publication without another code change.
- Never dial QUIC seeds through the browser or fall back from custom networks.

## Considered Options

1. Maintain unrelated frontend constants.
2. Share a bundled, transport-separated multiaddress resource and Rust resolver.
3. Fetch bootstrap configuration from a remote service at runtime.

## Decision

Use option 2. `ant-core/resources/bootstrap_peers.toml` contains `quic`, `names`
and `webrtc` arrays of multiaddresses. Native release packaging installs this file
under the existing filename. Legacy `peers` socket-address files remain readable.
The native CLI passes QUIC multiaddresses, including optional peer identities,
to the transport. Existing SocketAddr library entry points remain available.

Portable Rust validates each list with the shared transport parsers, rejects
wrong transports and duplicates, and provides mainnet payment identity and RPC
from evmlib. WASM exports only the WebRTC seed list and payment defaults.
No remote configuration service or node-provided RPC URL is introduced.

### Names, and the identity of a starting peer (added 2026-12-23)

`names` lists nodes by host name, as
`/dns4/<host name>/udp/<port>/quic/p2p/<peer ID>`. The peer ID is required. A
native client looks all names up at once, on threads of their own, and waits 3
seconds at most for all answers together. It takes the first global unicast IPv4
answer of each host name and leaves out a name without one. A browser looks up no
names. When a server moves, its host name gets the new address, and a client
that is already released reaches it.

DNS answers are not trusted, and an address can pass to somebody else. So a
native client accepts a starting peer whose entry carries a peer ID only when the
node that answers proves that peer ID, at the start and when it dials the
starting peers again after it lost every connection. This check is a change in
`vendor/saorsa-core`. Cargo applies `[patch.crates-io]` only in the top-level
workspace, so a project that takes `ant-core` without the `saorsa-core` patch
entry compiles but does not check the identity of a starting peer.

Explicit peers, and a selected manifest, are used alone, with no look-up. With
neither, a client uses the override file `darwin_bootstrap_peers.toml`, when there
is one, and then the bundled list. The bundled list is added to the file only when
at least one entry of the file carries the peer ID of a node in the bundled list.
A file that names none of these nodes belongs to another network and is used
alone: no bundled address or name is used with it. The rule needs no
setting in the file. The order is the file's addresses, then the entries from
names and the bundled addresses by turns, with each address once; an entry with a
peer ID replaces the same address without one. An entry from a name at a bundled
address with another peer ID is left out, so a wrong DNS answer does not remove
the bundled entry of the node at that address.

The CLI dials its saved peers (`darwin_client_peer_cache.json`) before the
starting peers. It does not read or write them with `--bootstrap`, with a
manifest, or when at least one starting peer carries a peer ID and none of these
peer IDs is of a node in the bundled list. Addresses without a peer ID do not
show which network they are in, so with only such addresses the saved peers are
used, and a client that used this network before can connect to it again.

darwin-node ships the same resource, and `scripts/darwin-node-pin.py --vendored`
checks that the two files are the same.

### Browser seeds

The WebRTC array starts empty. Reading defaults succeeds; attempting a default
browser connection fails clearly until seeds are supplied. Add verified complete
WebRTC multiaddresses to this resource, rebuild WASM, and publish the SDK to
activate defaults. Explicit browser profiles stay authoritative. Public seed
availability and certificate-rotation overlap are deployment responsibilities.

## Consequences

### Positive

- A single packaged resource covers both transports without losing pins.
- Applications can use Rust-owned mainnet payment defaults.
- Missing WebRTC seeds do not require placeholder or guessed addresses.

### Negative / Trade-offs

- TOML parsing is included in the portable core; it is an existing dependency.
- Older client versions cannot read the new resource format. Installers already
  preserve existing user configuration; new releases require the updated loader.
- Changing bundled seed certificates requires an updated artifact and overlap
  with previously published certificate pins.
- A resolver that does not answer delays a native start by 3 seconds.
- A client released before `names` rejects an override file that has that key.

### Neutral / Operational

- No wire or stored-data change. Bootstrap configuration gains a new format with
  a legacy reader. Native multiaddress APIs and WASM defaults are additive.
- SDK payment adapters still use explicit application/wallet providers; the
  exported default RPC can be passed when constructing those providers.
- Review and test browser seeds before publishing a mainnet-ready claim.

## Validation

Test legacy parsing, IPv4/IPv6 QUIC pins, transport isolation, malformed and
duplicate seeds, empty WebRTC defaults, and evmlib payment identity. Test names
without a peer ID, each source of starting peers with a stand-in for the look-up,
and a resolver that never answers. Exercise the
generated WASM and SDK default/custom connection paths. Run native CLI/core
checks and a real-browser isolated devnet probe; record limitations in the SDK
audit. Acceptance requires human engineering review.

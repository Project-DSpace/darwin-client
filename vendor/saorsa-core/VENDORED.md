# Vendored from crates.io (saorsa-core 0.30.0, sha256 25e3b19c...; upstream commit 5fdeea2, as its .cargo_vcs_info.json names it;
# re-vendored from 0.29.1 with the merge of upstream node 0.24.0, the four files patched then merged
# onto 0.30.0 without a conflict;
# MIT OR Apache-2.0, https://github.com/WithAutonomi/saorsa-core).
# The copy leaves out the crate's docs/, .github/, editor and agent settings and saved test output,
# none of which the build or the crate's tests read.
# There are three changes from upstream. The first is the order a peer's addresses are dialled in: a verified Direct
# address before the relay. AddressType::priority (src/peer_record.rs) is Direct, Relay, Unverified,
# Lan; select_dial_candidates_with_context (src/dht_network_manager.rs) dials LAN first for a peer on
# our own WAN IP, then Direct, then the relay (still skipped on our own WAN IP), then Unverified, then
# LAN when nothing else is known; NodeInfo::merge_typed_address (src/dht/core_engine.rs) stores
# addresses in the same order. Weighing one view of a peer against another keeps upstream's order
# (AddressType::tag_rank: Relay, Direct, Unverified, Lan): a lookup hint can't re-tag a relay address
# as Direct, and the lookup's tie-break between reports (best_tier_priority, src/client_routing.rs)
# is unchanged.
# Upstream's tests that pinned relay first now pin direct first; the direct_first_* tests, the tag
# rank and re-tag tests in src/dht/core_engine.rs and the tie-break test in src/client_routing.rs
# are new. That change can go once an upstream release dials a verified direct address before a relay.
# The second (from darwin-node ds.23) is in src/dht_network_manager.rs only: a peer's newer signed
# address record, published by the peer or relayed in a lookup, clears the dial-failure cache entries
# of the addresses in it, unchanged addresses included, so a node that restarts at the same address
# is dialled again without waiting out DIAL_FAILURE_CACHE_TTL (30 minutes). It adds
# DialFailureCache::clear_address (the address's own entry only: relay-IP suppression stays and no
# exemption is granted), clear_dial_failures_for_newer_record beside clear_dial_failures_for_published,
# and one call of it just after each of upstream's three calls of clear_dial_failures_for_published
# (apply_native_self_report; store_transport_address_set, there for every applied record, not only
# authoritative ones; and the PublishAddressSet handler). A copy at the same sequence is not applied,
# so it clears nothing. No value is added or changed. Its tests (newer_record_clears_an_unchanged_address,
# the_same_record_again_clears_nothing, newer_record_leaves_relay_ip_suppression,
# a_relayed_newer_record_clears_too, a_restarted_peer_is_dialled_again) are new. That change can go
# once an upstream release clears a failed address when its owner signs a newer record.
# The third is in src/network.rs and src/dht_network_manager.rs: a configured bootstrap address that
# carries a peer ID (/p2p/<id>) is accepted only when the peer that answers proves that identity. An
# address without one accepts any peer, as upstream does for every address. The start (Phase B of
# connect_bootstrap_peers) and the re-dial of a node or client that has lost every connection
# (maybe_rebootstrap) dial through one new function, dial_configured_bootstrap_peers. So the re-dial
# waits for each peer's identity, dials MAX_CONCURRENT_BOOTSTRAP_DIALS addresses at once instead of
# one after the other, and stops a client at CLIENT_BOOTSTRAP_TARGET, as the start does. Each dial
# runs in a task of its own, so a dial under way when a client stops still ends with its check.
# dial_bootstrap_addr_set moved from src/network.rs to src/dht_network_manager.rs for this, and gives
# the transport the address without the peer ID. Entries that name one address share one dial. A peer
# that proves another identity is refused (refuse_peer): its channel is closed, and it leaves the
# routing table when the transport has no other connection to it. For that, handle_peer_connected
# and revalidate_and_retry_admission add a peer only while it is connected. All three read that under
# the table's write lock (has_open_connection), from the transport's maps; for a channel on which a
# peer was refused (refused_channels), QUIC must also hold the connection open. A refused address of the
# close-group cache or the routing snapshot goes the same way. A peer that proved its identity at the
# address before the dial, such as one of the close-group cache, stays: the entry is not dialled and
# not counted. There is no list of refused peers, only of channels. No timeout, bound or target is added or changed. Its
# tests
# (a_refusal_after_the_admission_removes_the_peer, a_refusal_before_the_admission_keeps_the_peer_out,
# a_refused_peer_with_another_connection_stays,
# a_closed_second_channel_does_not_keep_a_refused_peer,
# a_message_read_after_the_close_does_not_keep_a_refused_peer,
# a_message_read_after_the_refusal_does_not_admit_the_peer,
# a_refusal_changes_nothing_for_other_peers,
# a_wrong_entry_leaves_a_peer_connected_before_at_its_address,
# a_candidate_refused_during_revalidation_is_not_admitted) are new, and darwin-node's
# tests/starting_peer_identity.rs runs it between real nodes. That change can go once an upstream
# release checks the peer ID of a configured bootstrap address, at the start and at the re-dial, and
# keeps a refused peer out of the routing table.
# Drop this copy once none of the changes is needed.

The copy's git objects. The Build workflow compares them with these on every
run, so a change to the copy is a change to this file too. The five patched
files are recorded one by one; the rest of the copy (every other file but this
one) is recorded as the sha256 of its `git ls-tree -r` lines. The rest is
crates.io 0.30.0's files unchanged, less what the copy leaves out (above);
0.30.0 itself dropped build.rs and tests/masque_relay_e2e.rs and added
src/dht_network_manager/closer_peers_tests.rs:

- src/client_routing.rs blob: 995f000c3c54e7e87b3d275738709ee6d018763d
- src/dht/core_engine.rs blob: e64a550e9f96500ed611238ca0a51f5c26de81ce
- src/dht_network_manager.rs blob: 989fa0819c7d69b5dc3d34712ea9f7595e51f215
- src/network.rs blob: 8dc8c9b9964f292649ca5a2c1544887448bcb2f3
- src/peer_record.rs blob: 14424e2e3e4a9db62e619f221c642baa49dc720f
- rest sha256: 2495aa1292ecce91f6fe39b5884a94f797fcb1e096233eb9585ceb2a12892c11

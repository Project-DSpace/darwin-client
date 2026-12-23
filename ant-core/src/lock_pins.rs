//! Versions the workspace lock must keep, read from the committed `Cargo.lock`,
//! and the vendored saorsa-core it holds, which dials a peer's verified direct
//! address before its relay and checks the identity of a starting peer.

use ant_protocol::transport::{AddressType, DHTNode, MultiAddr, PeerId};

/// The lock's versions of `package`, one per copy in the build graph.
fn locked_versions(package: &str) -> Vec<String> {
    let lock = include_str!("../../Cargo.lock");
    let name = format!("name = \"{package}\"");
    let mut versions = Vec::new();
    let mut lines = lock.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if line == name {
            if let Some(version) = lines
                .next()
                .and_then(|line| line.strip_prefix("version = \""))
                .and_then(|version| version.strip_suffix('"'))
            {
                versions.push(version.to_string());
            }
        }
    }
    versions
}

/// `version` as numbers, for comparing.
fn numbers(version: &str) -> Vec<u64> {
    version
        .split(['.', '-', '+'])
        .map_while(|part| part.parse().ok())
        .collect()
}

/// One saorsa-transport, at 0.38.2 or later: 0.38.2 reaps a QUIC reader task once
/// its connection ends, where 0.38.1 kept every past connection's reader allocated
/// for the life of the endpoint. The browser transport and the native network
/// library both build on it.
#[test]
fn the_lock_keeps_saorsa_transport_with_its_reader_task_fix() {
    let versions = locked_versions("saorsa-transport");
    assert_eq!(versions.len(), 1, "one saorsa-transport: {versions:?}");
    assert!(
        numbers(&versions[0]) >= numbers("0.38.2"),
        "saorsa-transport {} is older than 0.38.2",
        versions[0]
    );
}

/// One ant-protocol, the vendored copy with this network's price curve:
/// `[patch.crates-io]` puts vendor/ant-protocol in place of crates.io's, so the
/// lock holds it as a path package, without a `source`. ant-core requires
/// exactly that copy's version, so a fresh resolve, here or in a project that
/// takes ant-core by git and repeats the patch, can't pass it for a newer
/// crates.io release.
#[test]
fn the_lock_has_one_ant_protocol_the_vendored_copy() {
    let lock = include_str!("../../Cargo.lock");
    let entries: Vec<&str> = lock
        .split("[[package]]")
        .skip(1)
        .filter(|entry| entry.lines().any(|line| line == "name = \"ant-protocol\""))
        .collect();
    assert_eq!(entries.len(), 1, "one ant-protocol: {entries:?}");
    assert!(
        !entries[0].lines().any(|line| line.starts_with("source = ")),
        "ant-protocol is not the vendored copy: {}",
        entries[0]
    );

    let vendored = include_str!("../../vendor/ant-protocol/Cargo.toml")
        .lines()
        .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
        .expect("vendor/ant-protocol/Cargo.toml has a version");
    assert_eq!(locked_versions("ant-protocol"), [vendored]);
    let requirement = format!("ant-protocol = {{ version = \"={vendored}\",");
    assert!(
        include_str!("../Cargo.toml")
            .lines()
            .any(|line| line.starts_with(&requirement)),
        "ant-core/Cargo.toml doesn't require exactly ant-protocol {vendored}"
    );
}

/// The saorsa-core release vendor/saorsa-core is, and upstream's commit for it.
const SAORSA_CORE_VERSION: &str = "0.30.0";
const SAORSA_CORE_COMMIT: &str = "5fdeea2faa6858574597716499ec806dd297befe";

/// One saorsa-core, the vendored copy: `[patch.crates-io]` puts
/// vendor/saorsa-core in place of crates.io's, so the lock holds it as a path
/// package, without a `source`. The copy is saorsa-core 0.30.0's crates.io
/// release with only the changes its VENDORED.md describes, built against the
/// lock's one saorsa-transport (see the saorsa-transport pin above).
#[test]
fn the_lock_has_one_saorsa_core_the_vendored_copy() {
    let manifest: toml::Value =
        toml::from_str(include_str!("../../Cargo.toml")).expect("Cargo.toml is TOML");
    assert_eq!(
        manifest["patch"]["crates-io"]["saorsa-core"]["path"].as_str(),
        Some("vendor/saorsa-core"),
        "[patch.crates-io] must put vendor/saorsa-core in place of the crates.io release"
    );

    let lock = include_str!("../../Cargo.lock");
    let entries: Vec<&str> = lock
        .split("[[package]]")
        .skip(1)
        .filter(|entry| entry.lines().any(|line| line == "name = \"saorsa-core\""))
        .collect();
    assert_eq!(entries.len(), 1, "one saorsa-core: {entries:?}");
    assert!(
        !entries[0].lines().any(|line| line.starts_with("source = ")),
        "saorsa-core is not the vendored copy: {}",
        entries[0]
    );
    assert_eq!(locked_versions("saorsa-core"), [SAORSA_CORE_VERSION]);

    let vendored = include_str!("../../vendor/saorsa-core/Cargo.toml");
    let vendored: toml::Value =
        toml::from_str(vendored).expect("vendor/saorsa-core/Cargo.toml is TOML");
    assert_eq!(
        vendored["package"]["version"].as_str(),
        Some(SAORSA_CORE_VERSION)
    );
    let vcs = include_str!("../../vendor/saorsa-core/.cargo_vcs_info.json");
    assert!(
        vcs.contains(&format!("\"sha1\": \"{SAORSA_CORE_COMMIT}\"")),
        "vendor/saorsa-core is not saorsa-core {SAORSA_CORE_VERSION}'s release: {vcs}"
    );
}

/// The vendored copy dials a peer's verified direct address before its relay,
/// where upstream's dials the relay first. The client orders a peer's
/// addresses by `AddressType::priority` (`DHTNode::addresses_by_priority`), as
/// the network library's dial plan dials them: Direct, Relay, Unverified, Lan.
#[test]
fn a_verified_direct_address_is_dialled_before_a_relay() {
    assert!(AddressType::Direct.priority() < AddressType::Relay.priority());
    assert!(AddressType::Relay.priority() < AddressType::Unverified.priority());
    assert!(AddressType::Unverified.priority() < AddressType::Lan.priority());

    let entries = [
        ("/ip4/192.168.1.10/udp/9003/quic", AddressType::Lan),
        ("/ip6/2001:db8::9/udp/9002/quic", AddressType::Unverified),
        ("/ip4/198.51.100.1/udp/9000/quic", AddressType::Relay),
        ("/ip4/203.0.113.7/udp/9001/quic", AddressType::Direct),
    ];
    let address = |text: &str| text.parse::<MultiAddr>().expect("a valid address");
    let node = DHTNode {
        peer_id: PeerId::from_bytes([7u8; 32]),
        addresses: entries.iter().map(|&(text, _)| address(text)).collect(),
        address_types: entries.iter().map(|&(_, kind)| kind).collect(),
        distance: None,
        reliability: 1.0,
        address_authority: None,
    };
    assert_eq!(
        node.addresses_by_priority(),
        [
            "/ip4/203.0.113.7/udp/9001/quic",
            "/ip4/198.51.100.1/udp/9000/quic",
            "/ip6/2001:db8::9/udp/9002/quic",
            "/ip4/192.168.1.10/udp/9003/quic",
        ]
        .map(address)
    );
}

/// vendor/saorsa-core's own tests of the change, by file, each of which must
/// stay: the dial plan, the stored order, and the tag rank that keeps re-tagging
/// and the lookup's tie-break as upstream's.
const DIRECT_FIRST_TESTS: &[(&str, &str, &[&str])] = &[
    (
        "src/dht_network_manager.rs",
        include_str!("../../vendor/saorsa-core/src/dht_network_manager.rs"),
        &[
            "direct_first_direct_plus_relay_dials_direct_first",
            "direct_first_unverified_plus_relay_dials_relay_first",
            "direct_first_unverified_alone_is_still_dialled",
            "direct_first_full_order_direct_relay_unverified",
            "direct_first_same_wan_lan_stays_first",
            "direct_first_same_wan_relay_still_skipped",
            "direct_first_home_node_behind_nat_keeps_its_relay_first",
            "direct_first_lan_is_the_last_fallback",
            "direct_first_lookup_order_agrees_with_dial_order",
        ],
    ),
    (
        "src/dht/core_engine.rs",
        include_str!("../../vendor/saorsa-core/src/dht/core_engine.rs"),
        &[
            "address_type_priority_is_direct_relay_unverified_lan",
            "address_type_tag_rank_is_relay_direct_unverified_lan",
            "merge_typed_address_keeps_direct_before_relay",
            "upgrade_only_gossip_cannot_retag_relay_as_direct",
            "unsequenced_lookup_view_cannot_retag_relay_as_direct",
        ],
    ),
    (
        "src/client_routing.rs",
        include_str!("../../vendor/saorsa-core/src/client_routing.rs"),
        &["direct_first_leaves_the_lookup_tie_break_as_upstream_made_it"],
    ),
];

/// The vendored copy's tests of direct-first dialling are still there, and the
/// Build workflow runs its unit tests under this lock.
#[test]
fn the_direct_first_tests_stay_and_run() {
    for (path, source, names) in DIRECT_FIRST_TESTS {
        for name in *names {
            assert!(
                source.contains(&format!("fn {name}()")),
                "vendor/saorsa-core/{path} lost {name}, a test of direct-first dialling"
            );
        }
    }
    assert!(
        include_str!("../../.github/workflows/build.yml")
            .contains("run: cargo test --locked -p saorsa-core --lib"),
        "build.yml no longer runs vendor/saorsa-core's own tests"
    );
}

/// The body of `fn <name>` in `source`, from its signature to the next item
/// at the same indent.
fn function_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("no `{signature}` in vendor/saorsa-core"));
    let rest = &source[start..];
    let end = rest.find("\n    }\n").map_or(rest.len(), |end| end + 6);
    &rest[..end]
}

/// The kad read (ant-node ADR-0020) connects to each peer it asks through
/// `DhtNetworkManager::connect_lookup_peer` and asks FIND_NODE through
/// `find_node_on_peer`, both in the vendored copy. Each reaches the dial plan
/// that dials a verified direct address before a relay: connect_lookup_peer
/// and the FIND_NODE request go through `ensure_peer_channel`, whose dial
/// (`run_owned_dial`) goes through `dial_addresses`, which takes
/// `contextual_dial_plan`, which is
/// `select_dial_candidates_with_context`, the function the direct_first_*
/// tests pin. A re-vendoring that routes either around it fails here.
#[test]
fn the_kad_lookup_dials_through_the_direct_first_plan() {
    let source = include_str!("../../vendor/saorsa-core/src/dht_network_manager.rs");
    for (signature, calls) in [
        (
            "pub async fn connect_lookup_peer(",
            "self.ensure_peer_channel(",
        ),
        (
            "pub async fn find_node_on_peer(",
            ".send_find_node_lookup_request(",
        ),
        (
            "async fn send_find_node_lookup_request(",
            "self.ensure_peer_channel(",
        ),
        (
            "pub(crate) async fn ensure_peer_channel(",
            ".run_owned_dial(",
        ),
        ("async fn run_owned_dial(", "self.dial_addresses("),
        ("async fn dial_addresses(", "self.contextual_dial_plan("),
        (
            "async fn contextual_dial_plan(",
            "Self::select_dial_candidates_with_context(",
        ),
    ] {
        assert!(
            function_body(source, signature).contains(calls),
            "vendor/saorsa-core: `{signature}` no longer calls `{calls}`"
        );
    }
    assert!(
        include_str!("data/client/kad_get.rs").contains(".connect_lookup_peer(peer)"),
        "the kad read no longer connects through connect_lookup_peer"
    );
    assert!(
        include_str!("data/client/kad_get.rs").contains(".find_node_on_peer(peer, &self.address)"),
        "the kad read no longer asks FIND_NODE through find_node_on_peer"
    );
}

/// Every address of the bundled starting peers names a peer ID, and the
/// vendored copy accepts only the peer that proves it: the dial of the
/// configured peers passes each address's own peer ID to the dial that checks
/// it, both at the start and when a client that lost every connection dials
/// them again. Upstream's saorsa-core accepts any peer that answers, so a
/// re-vendoring that loses the check fails here.
#[test]
fn a_starting_peer_is_accepted_only_with_the_peer_id_its_address_names() {
    let manager = include_str!("../../vendor/saorsa-core/src/dht_network_manager.rs");
    for (signature, calls) in [
        (
            "pub async fn maybe_rebootstrap(",
            "self.dial_configured_bootstrap_peers(",
        ),
        (
            "async fn dial_configured_bootstrap_peers(",
            "addr.peer_id().copied()",
        ),
        (
            "async fn dial_configured_bootstrap_peers(",
            ".dial_bootstrap_addr_set(",
        ),
        (
            "async fn dial_bootstrap_addr_set(",
            "bootstrap_peer_identity_matches(*expected,",
        ),
        (
            "async fn dial_bootstrap_addr_set(",
            "if !accepts(real_peer_id)",
        ),
    ] {
        assert!(
            function_body(manager, signature).contains(calls),
            "vendor/saorsa-core: `{signature}` no longer has `{calls}`"
        );
    }
    assert!(
        include_str!("../../vendor/saorsa-core/src/network.rs")
            .contains(".dial_configured_bootstrap_peers("),
        "vendor/saorsa-core's start no longer dials the configured peers with the identity check"
    );
}

#[test]
fn versions_compare_by_number() {
    assert!(numbers("0.38.10") > numbers("0.38.2"));
    assert!(numbers("0.38.1") < numbers("0.38.2"));
    assert_eq!(numbers("0.23.0+ds.15"), vec![0, 23, 0]);
}

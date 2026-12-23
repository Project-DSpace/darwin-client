//! Release-bundled bootstrap multiaddresses and portable payment defaults.

use ant_protocol::transport::{MultiAddr, PeerId};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::browser::{
    parse_webrtc_direct_multiaddr, validate_browser_payment_network, BrowserPaymentNetwork,
};

const BOOTSTRAP: &str = include_str!("../resources/bootstrap_peers.toml");
/// The payment chain native builds use by default (`--evm-network robinhood`).
const PAYMENT_NETWORK: &str = include_str!("../resources/payment_network.toml");

/// Validated bootstrap addresses, separated by transport.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapSeeds {
    /// Native QUIC multiaddresses, including any supplied peer identity.
    pub quic: Vec<MultiAddr>,
    /// Native QUIC nodes by host name. `config::resolve_bootstrap_multiaddrs`
    /// looks the names up, in native builds only.
    #[serde(default)]
    pub names: Vec<NamedSeed>,
    /// Complete certificate-pinned WebRTC Direct multiaddresses.
    pub webrtc: Vec<String>,
}

/// A node by host name, written `/dns4/<host name>/udp/<port>/quic/p2p/<peer ID>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NamedSeed {
    /// The host name to look up, in lower case.
    pub host: String,
    /// The node's QUIC port.
    pub port: u16,
    /// The identity the node at that name must prove.
    pub peer_id: PeerId,
}

impl std::fmt::Display for NamedSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "/dns4/{}/udp/{}/quic/p2p/{}",
            self.host,
            self.port,
            self.peer_id.to_hex()
        )
    }
}

/// A configuration error detected before opening any network connection.
#[derive(Debug, thiserror::Error)]
#[error("invalid bootstrap configuration: {0}")]
pub struct NetworkDefaultsError(String);

/// Parse a QUIC multiaddress, accepting legacy socket addresses for migration.
pub fn parse_quic_seed(value: &str) -> Result<MultiAddr, NetworkDefaultsError> {
    let address = if let Ok(socket) = value.parse::<std::net::SocketAddr>() {
        MultiAddr::quic(socket)
    } else {
        value
            .parse::<MultiAddr>()
            .map_err(|e| NetworkDefaultsError(e.to_string()))?
    };
    if !address.is_quic() || address.socket_addr().is_none_or(|a| a.port() == 0) {
        return Err(NetworkDefaultsError(
            "expected a QUIC multiaddress with a nonzero port".into(),
        ));
    }
    Ok(address)
}

/// Parse a node named by host name:
/// `/dns4/<host name>/udp/<port>/quic/p2p/<peer ID>`. The peer ID is required:
/// a name can point anywhere, so only the peer ID says which node must answer.
pub fn parse_named_seed(value: &str) -> Result<NamedSeed, NetworkDefaultsError> {
    let invalid = || {
        NetworkDefaultsError(format!(
            "{value:?} is not /dns4/<host name>/udp/<nonzero port>/quic/p2p/<peer ID>"
        ))
    };
    let parts: Vec<&str> = value.split('/').collect();
    let ["", "dns4", host, "udp", port, "quic", "p2p", peer_id] = parts.as_slice() else {
        return Err(invalid());
    };
    let port = port.parse::<u16>().map_err(|_| invalid())?;
    let is_name_byte = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.');
    if port == 0 || host.is_empty() || !host.bytes().all(is_name_byte) {
        return Err(invalid());
    }
    Ok(NamedSeed {
        host: host.to_ascii_lowercase(),
        port,
        peer_id: PeerId::from_hex(peer_id).map_err(|_| invalid())?,
    })
}

/// Read the three lists. Legacy `peers` is an alias for `quic`.
pub fn parse_bootstrap_seeds(text: &str) -> Result<BootstrapSeeds, NetworkDefaultsError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        #[serde(default, alias = "peers")]
        quic: Vec<String>,
        #[serde(default)]
        names: Vec<String>,
        #[serde(default)]
        webrtc: Vec<String>,
    }
    let input: Input = toml::from_str(text).map_err(|e| NetworkDefaultsError(e.to_string()))?;
    let mut seen = HashSet::new();
    let mut quic = Vec::new();
    for value in input.quic {
        let address = parse_quic_seed(&value)?;
        if !seen.insert(address.to_string()) {
            return Err(NetworkDefaultsError("duplicate QUIC seed".into()));
        }
        quic.push(address);
    }
    let mut names = Vec::new();
    for value in input.names {
        let named = parse_named_seed(&value)?;
        if !seen.insert(named.to_string()) {
            return Err(NetworkDefaultsError("duplicate named seed".into()));
        }
        names.push(named);
    }
    let mut webrtc = Vec::new();
    for value in input.webrtc {
        let address = parse_webrtc_direct_multiaddr(&value)
            .map_err(|e| NetworkDefaultsError(e.to_string()))?
            .multiaddr;
        if !seen.insert(address.clone()) {
            return Err(NetworkDefaultsError("duplicate WebRTC seed".into()));
        }
        webrtc.push(address);
    }
    Ok(BootstrapSeeds {
        quic,
        names,
        webrtc,
    })
}

/// The same resource shipped by native release archives.
pub fn bundled_bootstrap_seeds() -> Result<BootstrapSeeds, NetworkDefaultsError> {
    parse_bootstrap_seeds(BOOTSTRAP)
}

/// Browser-only projection of the trusted mainnet configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserNetworkDefaults {
    pub id: String,
    pub seeds: Vec<String>,
    pub payment: BrowserPaymentNetwork,
    pub rpc_url: String,
}

/// Return defaults without connecting: the bundled WebRTC seeds and the
/// bundled payment network (Robinhood Chain, DARWIN), the same identity the
/// native client pays on by default.
pub fn browser_mainnet_defaults() -> Result<BrowserNetworkDefaults, NetworkDefaultsError> {
    #[derive(Deserialize)]
    struct Payment {
        chain_id: u64,
        rpc_url: String,
        payment_token_address: String,
        payment_vault_address: String,
    }
    let config: Payment =
        toml::from_str(PAYMENT_NETWORK).map_err(|e| NetworkDefaultsError(e.to_string()))?;
    let payment = validate_browser_payment_network(BrowserPaymentNetwork {
        chain_id: config.chain_id,
        payment_token_address: config.payment_token_address,
        payment_vault_address: config.payment_vault_address,
    })
    .map_err(|e| NetworkDefaultsError(e.to_string()))?;
    Ok(BrowserNetworkDefaults {
        id: "mainnet".into(),
        seeds: bundled_bootstrap_seeds()?.webrtc,
        payment,
        rpc_url: config.rpc_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_defaults_share_evm_identity_and_exclude_quic() {
        let seeds = bundled_bootstrap_seeds().unwrap();
        assert!(!seeds.quic.is_empty());
        assert!(!seeds.webrtc.is_empty());
        let browser = browser_mainnet_defaults().unwrap();
        assert_eq!(browser.seeds, seeds.webrtc);
        assert!(browser.seeds.iter().all(|s| s.contains("/webrtc-direct/")));
        // Robinhood Chain and the DARWIN vault, as the native client's default.
        assert_eq!(browser.payment.chain_id, 4663);
        assert_eq!(
            browser.payment.payment_token_address,
            "0x511f76a3de41f000ec11ea4fd212fb3587c6cef3"
        );
        assert_eq!(
            browser.payment.payment_vault_address,
            "0xe0f627986c0438de0e314b644f3c8aa21d3f4f6b"
        );
        assert!(browser.rpc_url.starts_with("https://"));
    }

    #[test]
    fn bundled_quic_seeds_are_both_nodes_of_every_server_with_their_peer_ids() {
        let seeds = bundled_bootstrap_seeds().unwrap();
        assert_eq!(seeds.quic.len(), 12);
        assert_eq!(seeds.webrtc.len(), 12);
        // Each node's browser address, by IP and port, and its peer ID.
        let browser: std::collections::HashMap<_, _> = seeds
            .webrtc
            .iter()
            .map(|seed| {
                let address: MultiAddr = seed.parse().unwrap();
                let id = *address.peer_id().unwrap();
                ((address.ip().unwrap(), address.port().unwrap()), id)
            })
            .collect();
        let mut ids = HashSet::new();
        let mut servers = HashSet::new();
        for seed in &seeds.quic {
            let id = seed
                .peer_id()
                .unwrap_or_else(|| panic!("{seed} has no peer ID"));
            let socket = seed.socket_addr().unwrap();
            assert!(matches!(socket.port(), 10000 | 10001), "{seed}");
            // The same node serves QUIC 1000 below its browser port.
            assert_eq!(
                browser.get(&(socket.ip(), socket.port() + 1000)),
                Some(id),
                "{seed}"
            );
            assert!(ids.insert(*id), "{seed} repeats a peer ID");
            servers.insert(socket.ip());
        }
        assert_eq!(servers.len(), 6);
        // Seeds are dialled in order, a few at a time: every server's first
        // node comes before any server's second, so the first dials spread.
        let (first, second) = seeds.quic.split_at(6);
        let ips = |seeds: &[MultiAddr], port| {
            seeds
                .iter()
                .map(|seed| {
                    let socket = seed.socket_addr().unwrap();
                    assert_eq!(socket.port(), port, "{seed}");
                    socket.ip()
                })
                .collect::<HashSet<_>>()
        };
        assert_eq!(ips(first, 10000), servers);
        assert_eq!(ips(second, 10001), servers);
    }

    #[test]
    fn bundled_names_are_both_nodes_of_five_hosts_with_their_peer_ids() {
        let seeds = bundled_bootstrap_seeds().unwrap();
        assert_eq!(seeds.names.len(), 10);
        let hosts: HashSet<_> = seeds.names.iter().map(|named| &named.host).collect();
        assert_eq!(hosts.len(), 5);
        let ids: HashSet<_> = seeds.names.iter().map(|named| named.peer_id).collect();
        assert_eq!(ids.len(), 10, "a peer ID is repeated");
        // Every host's first node comes before any host's second.
        let (first, second) = seeds.names.split_at(5);
        assert!(first.iter().all(|named| named.port == 10000));
        assert!(second.iter().all(|named| named.port == 10001));
        // A node in both lists has the same port in both.
        for named in &seeds.names {
            for address in &seeds.quic {
                if address.peer_id() == Some(&named.peer_id) {
                    assert_eq!(address.port(), Some(named.port), "{named}");
                }
            }
        }
    }

    #[test]
    fn parses_names_and_requires_their_peer_ids() {
        let id = "ab".repeat(32);
        let entry = format!("/dns4/Seed1.example.org/udp/10000/quic/p2p/{id}");
        let seeds = parse_bootstrap_seeds(&format!("names = [\"{entry}\"]")).unwrap();
        assert!(seeds.quic.is_empty() && seeds.webrtc.is_empty());
        assert_eq!(
            seeds.names,
            [NamedSeed {
                host: "seed1.example.org".into(),
                port: 10000,
                peer_id: PeerId::from_bytes([0xab; 32]),
            }]
        );
        assert_eq!(seeds.names[0].to_string(), entry.to_lowercase());

        for invalid in [
            "/dns4/seed1.example.org/udp/10000/quic".to_string(),
            "/dns4/seed1.example.org/udp/10000/quic/p2p/".to_string(),
            "/dns4/seed1.example.org/udp/10000/quic/p2p/abcd".to_string(),
            format!("/dns4/seed1.example.org/udp/0/quic/p2p/{id}"),
            format!("/dns4/seed1.example.org/udp/70000/quic/p2p/{id}"),
            format!("/dns4/seed1.example.org/tcp/10000/quic/p2p/{id}"),
            format!("/dns4//udp/10000/quic/p2p/{id}"),
            format!("/dns4/seed1 example/udp/10000/quic/p2p/{id}"),
            format!("/dns6/seed1.example.org/udp/10000/quic/p2p/{id}"),
            format!("/ip4/192.0.2.1/udp/10000/quic/p2p/{id}"),
            format!("{entry}/"),
        ] {
            let input = format!("names = [\"{invalid}\"]");
            assert!(parse_bootstrap_seeds(&input).is_err(), "{invalid}");
        }
        // The same entry twice, a name among the addresses, an unknown key.
        for input in [
            format!("names = [\"{entry}\", \"{entry}\"]"),
            format!("quic = [\"{entry}\"]"),
            format!("name = [\"{entry}\"]"),
        ] {
            assert!(parse_bootstrap_seeds(&input).is_err(), "{input}");
        }
    }

    #[test]
    fn preserves_quic_peer_pins_and_legacy_sockets() {
        let pin = format!("/ip6/::1/udp/10000/quic/p2p/{}", "ab".repeat(32));
        let seeds = parse_bootstrap_seeds(&format!("quic = [\"{pin}\"]\nwebrtc = []")).unwrap();
        assert_eq!(seeds.quic[0].to_string(), pin);
        let legacy = parse_bootstrap_seeds("peers = [\"127.0.0.1:10000\"]").unwrap();
        assert_eq!(legacy.quic[0].to_string(), "/ip4/127.0.0.1/udp/10000/quic");
    }

    #[test]
    fn keeps_valid_webrtc_seeds_separate_and_rejects_duplicates() {
        use base64::Engine;
        let mut hash = vec![0x12, 0x20];
        hash.extend([0xbb; 32]);
        let cert = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash);
        let endpoint = format!(
            "/ip4/127.0.0.1/udp/24000/webrtc-direct/certhash/u{cert}/p2p/{}",
            "ab".repeat(32)
        );
        let input =
            format!("quic = [\"/ip4/127.0.0.1/udp/10000/quic\"]\nwebrtc = [\"{endpoint}\"]");
        let parsed = parse_bootstrap_seeds(&input).unwrap();
        assert_eq!(parsed.quic.len(), 1);
        assert_eq!(parsed.webrtc, vec![endpoint.clone()]);
        assert!(
            parse_bootstrap_seeds(&format!("webrtc = [\"{endpoint}\", \"{endpoint}\"]")).is_err()
        );
        assert!(parse_bootstrap_seeds(&format!("quic = [\"{endpoint}\"]")).is_err());
    }

    #[test]
    fn rejects_wrong_transport_duplicates_and_invalid_seeds() {
        for input in [
            "quic = [\"/ip4/127.0.0.1/tcp/10000\"]",
            "quic = [\"127.0.0.1:0\"]",
            "quic = [\"invalid\"]",
            "quic = [\"127.0.0.1:10000\", \"/ip4/127.0.0.1/udp/10000/quic\"]",
            "webrtc = [\"/ip4/127.0.0.1/udp/10000/quic\"]",
            "webrtc = [\"127.0.0.1:10000\"]",
        ] {
            assert!(parse_bootstrap_seeds(input).is_err(), "{input}");
        }
    }
}

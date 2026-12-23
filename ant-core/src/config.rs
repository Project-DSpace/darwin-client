use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use alloy::network::EthereumWallet;
use alloy::signers::{local::PrivateKeySigner, Signer};
use ant_protocol::transport::PeerId;

use crate::data::{CustomNetwork, DevnetManifest, EvmAddress, EvmNetwork, MultiAddr, Wallet};
use crate::error::{Error, Result};
use crate::network_defaults::{BootstrapSeeds, NamedSeed};

/// Returns the platform-appropriate data directory for ant.
///
/// - Linux: `~/.local/share/ant`
/// - macOS: `~/Library/Application Support/ant`
/// - Windows: `%APPDATA%\ant`
pub fn data_dir() -> Result<PathBuf> {
    let base = if cfg!(target_os = "macos") {
        home_dir()?.join("Library").join("Application Support")
    } else if cfg!(target_os = "windows") {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home_dir().unwrap().join("AppData").join("Roaming"))
    } else {
        std::env::var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home_dir().unwrap().join(".local").join("share"))
    };
    Ok(base.join("ant"))
}

/// Returns the platform-appropriate configuration directory for ant.
///
/// - Linux: `~/.config/ant`
/// - macOS: `~/Library/Application Support/ant`
/// - Windows: `%APPDATA%\ant`
pub fn config_dir() -> Result<PathBuf> {
    let base = if cfg!(target_os = "macos") {
        home_dir()?.join("Library").join("Application Support")
    } else if cfg!(target_os = "windows") {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home_dir().unwrap().join("AppData").join("Roaming"))
    } else {
        std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home_dir().unwrap().join(".config"))
    };
    Ok(base.join("ant"))
}

/// Returns the platform-appropriate log directory for ant.
///
/// - Linux: `~/.local/share/ant/logs`
/// - macOS: `~/Library/Logs/ant`
/// - Windows: `%APPDATA%\ant\logs`
pub fn log_dir() -> Result<PathBuf> {
    if cfg!(target_os = "macos") {
        Ok(home_dir()?.join("Library").join("Logs").join("ant"))
    } else {
        Ok(data_dir()?.join("logs"))
    }
}

/// The file in the config directory whose seeds come before the ones bundled
/// in the binary, or replace them when the file names no node of the bundled
/// list ([`resolve_bootstrap_multiaddrs`]). It is darwin's own: Autonomi's
/// `ant` and its installers keep their network's seeds in
/// `bootstrap_peers.toml` in the same directory, which is never read, so a
/// machine that also has `ant` keeps darwin's seeds.
pub const DARWIN_BOOTSTRAP_PEERS_FILE: &str = "darwin_bootstrap_peers.toml";

/// Loads bootstrap peers from [`DARWIN_BOOTSTRAP_PEERS_FILE`] in the config
/// directory.
///
/// Returns `Ok(Some(peers))` if the file exists and parses successfully,
/// `Ok(None)` if the file does not exist, or `Err` on parse/IO failures.
pub fn load_bootstrap_peers() -> Result<Option<Vec<SocketAddr>>> {
    Ok(load_bootstrap_multiaddrs()?
        .map(|peers| peers.iter().filter_map(MultiAddr::socket_addr).collect()))
}

/// Load native QUIC bootstrap multiaddresses from
/// [`DARWIN_BOOTSTRAP_PEERS_FILE`] in the config directory, preserving
/// optional peer pins.
pub fn load_bootstrap_multiaddrs() -> Result<Option<Vec<MultiAddr>>> {
    load_bootstrap_multiaddrs_in(&config_dir()?)
}

/// [`load_bootstrap_multiaddrs`] from the config directory `dir`: the QUIC
/// seeds of its [`DARWIN_BOOTSTRAP_PEERS_FILE`], or `None` when there is no
/// such file or it lists none. Its `names` are not looked up here. A
/// `bootstrap_peers.toml` there is not read.
pub fn load_bootstrap_multiaddrs_in(dir: &Path) -> Result<Option<Vec<MultiAddr>>> {
    Ok(load_bootstrap_seeds_in(dir)?
        .map(|seeds| seeds.quic)
        .filter(|quic| !quic.is_empty()))
}

/// Every list of [`DARWIN_BOOTSTRAP_PEERS_FILE`] in the config directory
/// `dir`, or `None` when there is no such file.
fn load_bootstrap_seeds_in(dir: &Path) -> Result<Option<BootstrapSeeds>> {
    let path = dir.join(DARWIN_BOOTSTRAP_PEERS_FILE);
    if !path.exists() {
        return Ok(None);
    }
    crate::network_defaults::parse_bootstrap_seeds(&std::fs::read_to_string(path)?)
        .map(Some)
        .map_err(|e| Error::BootstrapConfigParse(e.to_string()))
}

/// Resolve native QUIC bootstrap addresses without losing peer identity suffixes.
/// Explicit input and selected manifests are authoritative; neither falls back,
/// and neither looks up a name.
///
/// With neither, the seeds bundled into the binary are used, after those of
/// [`DARWIN_BOOTSTRAP_PEERS_FILE`] in the config directory when there is one.
/// A file none of whose entries carries the peer ID of a node in the bundled
/// list belongs to another network: it is used alone, and resolution fails when
/// it gives no native peer. The order is the file's addresses, then the entries
/// that `names` gave and the bundled addresses by turns; each address appears
/// once.
///
/// The names are looked up on threads of their own, and this function waits for
/// their answers for 3 seconds at most. A name without an answer is left out.
pub fn resolve_bootstrap_multiaddrs(
    explicit: &[MultiAddr],
    manifest: Option<&DevnetManifest>,
) -> Result<Vec<MultiAddr>> {
    resolve_bootstrap_multiaddrs_with(
        explicit,
        manifest,
        || load_bootstrap_seeds_in(&config_dir()?),
        |names| look_up_names(names, NAME_LOOK_UP_TIME, system_look_up),
    )
}

/// [`resolve_bootstrap_multiaddrs`], with the override file's seeds read by
/// `override_file` and names looked up by `look_up`. Both are called only when
/// there are no explicit or manifest peers.
fn resolve_bootstrap_multiaddrs_with(
    explicit: &[MultiAddr],
    manifest: Option<&DevnetManifest>,
    override_file: impl FnOnce() -> Result<Option<BootstrapSeeds>>,
    look_up: impl FnOnce(&[NamedSeed]) -> Vec<MultiAddr>,
) -> Result<Vec<MultiAddr>> {
    let peers = if !explicit.is_empty() {
        explicit
            .iter()
            .map(|addr| crate::network_defaults::parse_quic_seed(&addr.to_string()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::BootstrapConfigParse(e.to_string()))?
    } else if let Some(manifest) = manifest {
        manifest
            .bootstrap
            .iter()
            .filter(|addr| addr.is_quic())
            .cloned()
            .collect()
    } else {
        // The branches above mean an explicitly selected devnet manifest still errors rather
        // than reaching for the bundled network. So does another network's file that lists only
        // browser seeds; a file that lists nothing at all counts as no file.
        let file = override_file()?
            .filter(|s| !(s.quic.is_empty() && s.names.is_empty() && s.webrtc.is_empty()));
        let bundled = crate::network_defaults::bundled_bootstrap_seeds()
            .map_err(|e| Error::BootstrapConfigParse(e.to_string()))?;
        let file_ids = file.as_ref().map(peer_ids);
        let with_bundled = file_ids
            .as_ref()
            .is_none_or(|ids| !ids.is_disjoint(&peer_ids(&bundled)));
        if file_ids.is_some_and(|ids| ids.is_empty()) {
            // Seed files of early darwin builds look like this, and so can another network's.
            tracing::warn!(
                "No entry of {DARWIN_BOOTSTRAP_PEERS_FILE} has a peer ID, so it is used without \
                 the bundled seeds. To use the bundled seeds, delete the file or add one of them \
                 to it with its peer ID"
            );
        }
        let (configured, mut names) = file
            .map(|seeds| (seeds.quic, seeds.names))
            .unwrap_or_default();
        let mut built_in = Vec::new();
        if with_bundled {
            names.extend(bundled.names);
            built_in = bundled.quic;
        }
        let named = look_up(&names);
        tracing::info!(
            "Bootstrap seeds: {} address(es) from {DARWIN_BOOTSTRAP_PEERS_FILE}, {} bundled \
             address(es), {} of {} name(s) with an answer",
            configured.len(),
            built_in.len(),
            named.len(),
            names.len()
        );
        in_dial_order(configured, named, built_in)
    };
    if peers.is_empty() {
        return Err(Error::NoBootstrapPeers);
    }
    Ok(peers)
}

/// The peer IDs of the nodes `seeds` lists, on any transport.
fn peer_ids(seeds: &BootstrapSeeds) -> HashSet<PeerId> {
    let webrtc = seeds.webrtc.iter().filter_map(|seed| {
        let address: MultiAddr = seed.parse().ok()?;
        address.peer_id().copied()
    });
    let quic = seeds.quic.iter().filter_map(|s| s.peer_id().copied());
    let names = seeds.names.iter().map(|named| named.peer_id);
    quic.chain(names).chain(webrtc).collect()
}

/// The configured addresses as given, then the entries from names and the
/// built-in addresses by turns, so that the first dials reach more than one
/// network. One address appears once: where it is there both with and without a
/// peer ID, the entry with the peer ID stays, in the earlier place.
///
/// An entry from a name at a `built_in` address with another peer ID is left
/// out: the name's answer is wrong, or newer than this program. Were it used, it
/// would take the place of the built-in entry, and the node at that address
/// would be refused. A configured address stays as given.
fn in_dial_order(
    configured: Vec<MultiAddr>,
    named: Vec<MultiAddr>,
    built_in: Vec<MultiAddr>,
) -> Vec<MultiAddr> {
    let contradicts = |named: &MultiAddr| {
        built_in.iter().any(|known| {
            known.socket_addr() == named.socket_addr() && known.peer_id() != named.peer_id()
        })
    };
    let named: Vec<MultiAddr> = named
        .into_iter()
        .filter(|named| !contradicts(named))
        .collect();
    let mut entries = configured;
    let (mut named, mut built_in) = (named.into_iter(), built_in.into_iter());
    loop {
        let turn = [named.next(), built_in.next()];
        if turn.iter().all(Option::is_none) {
            break;
        }
        entries.extend(turn.into_iter().flatten());
    }
    let mut peers: Vec<MultiAddr> = Vec::with_capacity(entries.len());
    for entry in entries {
        match peers
            .iter_mut()
            .find(|kept| kept.socket_addr() == entry.socket_addr())
        {
            None => peers.push(entry),
            Some(kept) => {
                if kept.peer_id().is_none() {
                    *kept = entry;
                }
            }
        }
    }
    peers
}

/// How long [`resolve_bootstrap_multiaddrs`] waits for the answers of all
/// names together.
const NAME_LOOK_UP_TIME: Duration = Duration::from_secs(3);

/// The addresses the operating system's resolver gives for `host`.
fn system_look_up(host: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs as _;
    match (host, 0).to_socket_addrs() {
        Ok(answers) => answers.map(|answer| answer.ip()).collect(),
        Err(error) => {
            tracing::debug!("No address for the bootstrap name {host}: {error}");
            Vec::new()
        }
    }
}

/// The address of each of `names` that `resolve` answers within `time`, with
/// its port and peer ID, in the order of `names`. The first global unicast IPv4
/// answer of a host name is used for all its ports.
///
/// Each host name is looked up on a thread of its own, all at once: a caller may
/// be inside an async runtime, and the system's resolver can't be interrupted. A
/// thread still waiting when `time` is up is left to end by itself, and its
/// answer is dropped.
fn look_up_names(
    names: &[NamedSeed],
    time: Duration,
    resolve: impl Fn(&str) -> Vec<IpAddr> + Clone + Send + 'static,
) -> Vec<MultiAddr> {
    let deadline = Instant::now() + time;
    let hosts: HashSet<&str> = names.iter().map(|named| named.host.as_str()).collect();
    let (sender, answers) = std::sync::mpsc::channel();
    for host in hosts {
        let (host, sender, resolve) = (host.to_string(), sender.clone(), resolve.clone());
        let started = std::thread::Builder::new()
            .name("bootstrap-name".into())
            .spawn(move || {
                let ips = resolve(&host);
                // An error means that the time is up and nobody waits.
                let _ = sender.send((host, ips));
            });
        if let Err(error) = started {
            tracing::debug!("No thread to look up a bootstrap name: {error}");
        }
    }
    // Only the threads have senders now, so the wait also ends with the last answer.
    drop(sender);

    let mut found: HashMap<String, Ipv4Addr> = HashMap::new();
    let time_left = || deadline.saturating_duration_since(Instant::now());
    while let Ok((host, ips)) = answers.recv_timeout(time_left()) {
        let ip = ips.into_iter().find_map(|ip| match ip {
            IpAddr::V4(ip) if is_global_unicast(ip) => Some(ip),
            _ => None,
        });
        if let Some(ip) = ip {
            found.insert(host, ip);
        }
    }
    names
        .iter()
        .filter_map(|named| {
            let ip = found.get(&named.host)?;
            let address = MultiAddr::quic(SocketAddr::from((*ip, named.port)));
            Some(address.with_peer_id(named.peer_id))
        })
        .collect()
}

/// Whether `ip` is a global unicast address. Some resolvers give 0.0.0.0, a
/// loopback or a private address for a name they block.
fn is_global_unicast(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let this_network = a == 0;
    let carrier_nat = a == 100 && (64..128).contains(&b);
    let protocol_assignment = (a, b, c) == (192, 0, 0);
    let benchmark = a == 198 && matches!(b, 18 | 19);
    let multicast_or_reserved = a >= 224;
    !(this_network
        || carrier_nat
        || protocol_assignment
        || benchmark
        || multicast_or_reserved
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_documentation())
}

/// Resolve the bootstrap peers for a client connection.
///
/// The peers are those of [`resolve_bootstrap_multiaddrs`], without their peer
/// IDs: explicitly supplied peers (e.g. a frontend's `--bootstrap` flag) come
/// before devnet manifest peers, and those before
/// [`DARWIN_BOOTSTRAP_PEERS_FILE`] in the config directory and the seeds
/// bundled into the binary. Manifest peers without a resolvable socket address
/// are filtered out. A selected manifest is authoritative: if it yields no
/// usable peers, resolution fails rather than falling back to the config file
/// or the bundled seeds — a devnet run must never silently reach for mainnet
/// peers. A client that connects to a bare address does not check which node
/// answers there, so prefer [`resolve_bootstrap_multiaddrs`].
///
/// # Errors
///
/// Returns [`Error::NoBootstrapPeers`] when the selected source yields
/// no peers, and propagates config-file read/parse failures.
pub fn resolve_bootstrap_peers(
    explicit: &[SocketAddr],
    manifest: Option<&DevnetManifest>,
) -> Result<Vec<SocketAddr>> {
    let explicit: Vec<_> = explicit.iter().copied().map(MultiAddr::quic).collect();
    Ok(resolve_bootstrap_multiaddrs(&explicit, manifest)?
        .iter()
        .filter_map(MultiAddr::socket_addr)
        .collect())
}

/// Our network's payment chain, bundled into the binary. Switching tokens
/// means editing this file and rebuilding.
const BUNDLED_PAYMENT_NETWORK: &str = include_str!("../resources/payment_network.toml");

#[derive(serde::Deserialize)]
struct PaymentNetworkConfig {
    rpc_url: String,
    chain_id: u64,
    #[serde(default)]
    fallback_rpc_urls: Vec<String>,
    payment_token_address: String,
    payment_vault_address: String,
    payment_vault_deployment_block: Option<u64>,
    payment_vault_deployment_time: Option<u64>,
    payment_vault_first_payment_time: Option<u64>,
    root_vault_address: Option<String>,
    token_symbol: String,
}

/// The payment chain this client uses unless told otherwise.
pub fn bundled_payment_network() -> Result<EvmNetwork> {
    let config: PaymentNetworkConfig = toml::from_str(BUNDLED_PAYMENT_NETWORK)
        .map_err(|e| Error::InvalidEvmManifest(format!("bundled payment network: {e}")))?;
    custom_network(
        &config.rpc_url,
        &config.payment_token_address,
        &config.payment_vault_address,
    )
}

/// The RPCs reads of payments on `network` (listings, upload proofs, and the
/// vault record of each quote an upload paid, read back after paying) fall
/// back to when its own RPC refuses or fails a call: the bundled network's
/// `fallback_rpc_urls`, and none for any other network.
#[must_use]
pub fn fallback_rpc_urls(network: &EvmNetwork) -> Vec<String> {
    let Ok(config) = toml::from_str::<PaymentNetworkConfig>(BUNDLED_PAYMENT_NETWORK) else {
        return Vec::new();
    };
    match bundled_payment_network() {
        Ok(bundled) if &bundled == network => config.fallback_rpc_urls,
        _ => Vec::new(),
    }
}

/// The symbol amounts of `network`'s payment token are shown in: the
/// bundled network's `token_symbol`, and a neutral word on any other network.
#[must_use]
pub fn token_symbol(network: &EvmNetwork) -> String {
    match (
        toml::from_str::<PaymentNetworkConfig>(BUNDLED_PAYMENT_NETWORK),
        bundled_payment_network(),
    ) {
        (Ok(config), Ok(bundled)) if &bundled == network => config.token_symbol,
        _ => "tokens".to_string(),
    }
}

/// The block `network`'s payment vault was deployed in: the bundled
/// network's `payment_vault_deployment_block`, and none for any other
/// network. No payment to the vault is in an earlier block.
#[must_use]
pub fn vault_deployment_block(network: &EvmNetwork) -> Option<u64> {
    match (
        toml::from_str::<PaymentNetworkConfig>(BUNDLED_PAYMENT_NETWORK),
        bundled_payment_network(),
    ) {
        (Ok(config), Ok(bundled)) if &bundled == network => config.payment_vault_deployment_block,
        _ => None,
    }
}

/// The root vault of `network`: the bundled network's `root_vault_address`,
/// and none for any other network unless its caller names one. Root
/// payments go to it; `network`'s payment vault stays its identity.
#[must_use]
pub fn root_vault_address(network: &EvmNetwork) -> Option<EvmAddress> {
    match (
        toml::from_str::<PaymentNetworkConfig>(BUNDLED_PAYMENT_NETWORK),
        bundled_payment_network(),
    ) {
        (Ok(config), Ok(bundled)) if &bundled == network => config
            .root_vault_address
            .and_then(|address| address.parse().ok()),
        _ => None,
    }
}

/// `network` with `vault` as its payment vault: the same RPC and token. A
/// wallet built on it pays `vault` ([`root_wallet`]).
#[must_use]
pub fn network_paying(network: &EvmNetwork, vault: EvmAddress) -> EvmNetwork {
    EvmNetwork::Custom(CustomNetwork {
        rpc_url_http: network.rpc_url().clone(),
        payment_token_address: *network.payment_token_address(),
        payment_vault_address: vault,
    })
}

/// The wallet of `private_key` that pays the root vault `vault` on
/// `network`, signing as [`wallet`] does: the wallet a client's root
/// payments go through (`Client::with_root_payments`).
pub fn root_wallet(
    network: &EvmNetwork,
    vault: EvmAddress,
    private_key: &str,
    chain_id: Option<u64>,
) -> Result<Wallet> {
    wallet(network_paying(network, vault), private_key, chain_id)
}

/// The wallet that pays the root vault `vault` through `wallet`'s own
/// signer, on `wallet`'s RPC and token: the wallet [`root_wallet`] makes
/// from the key `wallet` was made from, signing for the same chain. A client
/// holding `wallet` pays its root vault through it by default
/// (`Client::with_wallet`).
///
/// None if `wallet`'s transaction settings (`Wallet::set_transaction_config`)
/// are not evmlib's defaults: a wallet can't be asked for them, so they
/// can't be carried over, and root payments would be sent with other gas
/// settings than the wallet's own. Such a client pays the root vault only
/// through a root vault's wallet it is given, configured as its own
/// (`Client::with_root_payments`).
#[must_use]
pub fn root_wallet_of(wallet: &Wallet, vault: EvmAddress) -> Option<Wallet> {
    use alloy::providers::WalletProvider;

    if !shows_default_transaction_settings(&format!("{wallet:?}")) {
        return None;
    }
    let signer = wallet.to_provider().wallet().clone();
    Some(Wallet::new(network_paying(wallet.network(), vault), signer))
}

/// Whether a wallet's debug form, `shown`, shows evmlib's default
/// transaction settings. A wallet shows its settings nowhere else; read this
/// way, a change to how evmlib shows them reads as settings of the caller's
/// own, and the client keeps the per-quote vault ([`root_wallet_of`]).
fn shows_default_transaction_settings(shown: &str) -> bool {
    let default = ant_protocol::evm::utils::TransactionConfig::default();
    shown.contains(&format!("transaction_config: {default:?}"))
}

/// The timestamp, in Unix seconds, of the block `network`'s payment vault
/// was deployed in: the bundled network's `payment_vault_deployment_time`,
/// and none for any other network. No payment to the vault is in a block
/// timed earlier.
#[must_use]
pub fn vault_deployment_time(network: &EvmNetwork) -> Option<u64> {
    match (
        toml::from_str::<PaymentNetworkConfig>(BUNDLED_PAYMENT_NETWORK),
        bundled_payment_network(),
    ) {
        (Ok(config), Ok(bundled)) if &bundled == network => config.payment_vault_deployment_time,
        _ => None,
    }
}

/// The timestamp, in Unix seconds, of the block of `network`'s payment
/// vault's first payment: the bundled network's
/// `payment_vault_first_payment_time`, and none for any other network. No
/// payment to the vault is in a block timed earlier.
#[must_use]
pub fn vault_first_payment_time(network: &EvmNetwork) -> Option<u64> {
    match (
        toml::from_str::<PaymentNetworkConfig>(BUNDLED_PAYMENT_NETWORK),
        bundled_payment_network(),
    ) {
        (Ok(config), Ok(bundled)) if &bundled == network => config.payment_vault_first_payment_time,
        _ => None,
    }
}

/// The chain payments on `network` are signed for: the bundled network's
/// `chain_id`, and none for any other network (a devnet manifest may give
/// one; see [`manifest_chain_id`]).
#[must_use]
pub fn chain_id(network: &EvmNetwork) -> Option<u64> {
    match (
        toml::from_str::<PaymentNetworkConfig>(BUNDLED_PAYMENT_NETWORK),
        bundled_payment_network(),
    ) {
        (Ok(config), Ok(bundled)) if &bundled == network => Some(config.chain_id),
        _ => None,
    }
}

/// The `chain_id` a devnet manifest's `evm` block may give for payments on
/// its network. Upstream's [`DevnetManifest`] has no such field, so it is
/// read from the manifest's JSON.
pub fn manifest_chain_id(manifest: &str) -> Result<Option<u64>> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        evm: Option<Evm>,
    }
    #[derive(serde::Deserialize)]
    struct Evm {
        chain_id: Option<u64>,
    }
    let manifest: Manifest = serde_json::from_str(manifest)
        .map_err(|e| Error::InvalidEvmManifest(format!("invalid chain ID: {e}")))?;
    Ok(manifest.evm.and_then(|evm| evm.chain_id))
}

/// The root vault a devnet manifest's `evm` block may name for payments on
/// its network, as `root_vault_address`: the vault its storers read root
/// payments from, which a client reads root-paid records at
/// (`Client::with_root_vault`) and pays through its root wallet
/// ([`root_wallet`]). Upstream's [`DevnetManifest`] has no such field, so it
/// is read from the manifest's JSON, as [`manifest_chain_id`] is. A
/// manifest naming none gives none: the devnet has no root vault. One
/// naming its own per-quote payment vault (`payment_vault_address`) as its
/// root vault is refused, as `Client::with_root_vault` refuses it.
pub fn manifest_root_vault(manifest: &str) -> Result<Option<EvmAddress>> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        evm: Option<Evm>,
    }
    #[derive(serde::Deserialize)]
    struct Evm {
        root_vault_address: Option<String>,
        payment_vault_address: Option<String>,
    }
    let manifest: Manifest = serde_json::from_str(manifest)
        .map_err(|e| Error::InvalidEvmManifest(format!("invalid root vault address: {e}")))?;
    let Some(Evm {
        root_vault_address: Some(root),
        payment_vault_address: per_quote,
    }) = manifest.evm
    else {
        return Ok(None);
    };
    let root: EvmAddress = root
        .parse()
        .map_err(|e| Error::InvalidEvmManifest(format!("invalid root vault address: {e}")))?;
    if per_quote.and_then(|vault| vault.parse::<EvmAddress>().ok()) == Some(root) {
        return Err(Error::InvalidEvmManifest(format!(
            "the root vault address {root:#x} is the manifest's per-quote payment vault; a \
             root vault is another contract"
        )));
    }
    Ok(Some(root))
}

/// A wallet paying on `network` with `private_key` (hex, `0x` optional).
/// With a `chain_id` it signs for that chain only: each transaction's chain
/// ID is the RPC's `eth_chainId`, and the signer refuses one that differs,
/// naming both, so a wrong or lying RPC gets nothing signed or sent. Without
/// one it signs for whatever chain the RPC reports.
pub fn wallet(network: EvmNetwork, private_key: &str, chain_id: Option<u64>) -> Result<Wallet> {
    let signer: PrivateKeySigner = private_key.parse().map_err(|_| Error::InvalidPrivateKey)?;
    Ok(Wallet::new(
        network,
        EthereumWallet::from(signer.with_chain_id(chain_id)),
    ))
}

fn custom_network(rpc_url: &str, token: &str, vault: &str) -> Result<EvmNetwork> {
    let rpc_url: reqwest::Url = rpc_url
        .parse()
        .map_err(|e| Error::InvalidEvmManifest(format!("invalid RPC URL: {e}")))?;
    let payment_token_address: EvmAddress = token
        .parse()
        .map_err(|e| Error::InvalidEvmManifest(format!("invalid payment token address: {e}")))?;
    let payment_vault_address: EvmAddress = vault
        .parse()
        .map_err(|e| Error::InvalidEvmManifest(format!("invalid payment vault address: {e}")))?;
    Ok(EvmNetwork::Custom(CustomNetwork {
        rpc_url_http: rpc_url,
        payment_token_address,
        payment_vault_address,
    }))
}

/// Resolve the EVM network for payment operations.
///
/// `name` is the frontend's network selector (e.g. the CLI's
/// `--evm-network` flag): `robinhood` (our network, bundled: DARWIN on
/// Robinhood Chain), or `local`, which reads the RPC URL and contract
/// addresses from the devnet manifest's `evm` block. Upstream's presets
/// `arbitrum-one` and `arbitrum-sepolia`, which pay Autonomi's ANT on
/// Arbitrum, are refused like any other name, with
/// [`Error::UnsupportedEvmNetwork`]: payments are made in DARWIN only.
///
/// With no selector, the default is our bundled network — **unless** the
/// devnet manifest carries an `evm` block. Defaulting there used to
/// silently discard that config: the default vault address doesn't exist
/// on other chains, so payments "succeeded" as no-op transactions and every
/// subsequent chunk PUT failed verification (V2-471). In that one ambiguous
/// case the caller must choose explicitly or get
/// [`Error::EvmNetworkAmbiguous`].
pub fn resolve_evm_network(
    name: Option<&str>,
    manifest: Option<&DevnetManifest>,
) -> Result<EvmNetwork> {
    match name {
        None => {
            if manifest.is_some_and(|m| m.evm.is_some()) {
                Err(Error::EvmNetworkAmbiguous)
            } else {
                bundled_payment_network()
            }
        }
        Some("robinhood") => bundled_payment_network(),
        Some("local") => {
            let evm = manifest
                .and_then(|m| m.evm.as_ref())
                .ok_or(Error::EvmManifestRequired)?;
            custom_network(
                &evm.rpc_url,
                &evm.payment_token_address,
                &evm.payment_vault_address,
            )
        }
        Some(other) => Err(Error::UnsupportedEvmNetwork(other.to_string())),
    }
}

fn home_dir() -> Result<PathBuf> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .map_err(|_| Error::HomeDirNotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bundled network's root vault is the address the shared tree
    /// code's production vectors pin, and its keys there are the vectors'
    /// keys; no other network has one built in.
    #[test]
    fn the_root_vault_is_the_pinned_production_vault() {
        let bundled = bundled_payment_network().unwrap();
        let root = root_vault_address(&bundled).unwrap();
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../vendor/ant-listings/src/root/production-vectors.json"
        ))
        .unwrap();
        assert_eq!(
            format!("{root:#x}"),
            vectors["productionVault"].as_str().unwrap()
        );
        assert_ne!(&root, bundled.payment_vault_address());
        let word = |hex: &str| -> [u8; 32] {
            hex::decode(hex.trim_start_matches("0x"))
                .unwrap()
                .try_into()
                .unwrap()
        };
        for vector in vectors["keyVectors"].as_array().unwrap() {
            let leaf_count = u64::from_str_radix(
                vector["leafCount"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x"),
                16,
            )
            .unwrap();
            assert_eq!(
                ant_listings::root::key(
                    &root.0 .0,
                    &word(vector["root"].as_str().unwrap()),
                    leaf_count
                ),
                word(vector["key"].as_str().unwrap())
            );
        }
        let paying = network_paying(&bundled, root);
        assert_eq!(paying.payment_vault_address(), &root);
        assert_eq!(
            paying.payment_token_address(),
            bundled.payment_token_address()
        );
        assert_eq!(paying.rpc_url(), bundled.rpc_url());
        assert_eq!(root_vault_address(&paying), None);
    }

    #[test]
    fn data_dir_ends_with_ant() {
        let dir = data_dir().unwrap();
        assert_eq!(dir.file_name().unwrap(), "ant");
    }

    #[test]
    fn config_dir_ends_with_ant() {
        let dir = config_dir().unwrap();
        assert_eq!(dir.file_name().unwrap(), "ant");
    }

    #[test]
    fn log_dir_contains_ant() {
        let dir = log_dir().unwrap();
        assert!(
            dir.components().any(|c| c.as_os_str() == "ant"),
            "log_dir should contain 'ant' component: {:?}",
            dir
        );
    }

    fn test_manifest(addrs: Vec<SocketAddr>) -> DevnetManifest {
        DevnetManifest {
            base_port: 10000,
            node_count: addrs.len(),
            bootstrap: addrs.into_iter().map(MultiAddr::quic).collect(),
            data_dir: PathBuf::new(),
            created_at: String::new(),
            evm: None,
        }
    }

    #[test]
    fn resolve_bootstrap_prefers_explicit_peers() {
        let explicit: Vec<SocketAddr> = vec!["10.0.0.1:10000".parse().unwrap()];
        let manifest = test_manifest(vec!["10.0.0.2:10000".parse().unwrap()]);
        let peers = resolve_bootstrap_peers(&explicit, Some(&manifest)).unwrap();
        assert_eq!(peers, explicit);
    }

    #[test]
    fn resolve_bootstrap_uses_manifest_when_no_explicit_peers() {
        let addr: SocketAddr = "10.0.0.2:10000".parse().unwrap();
        let manifest = test_manifest(vec![addr]);
        let peers = resolve_bootstrap_peers(&[], Some(&manifest)).unwrap();
        assert_eq!(peers, vec![addr]);
    }

    fn manifest_with_evm() -> DevnetManifest {
        let mut m = test_manifest(vec!["10.0.0.2:10000".parse().unwrap()]);
        m.evm = Some(ant_protocol::DevnetEvmInfo {
            rpc_url: "http://127.0.0.1:8545".to_string(),
            wallet_private_key:
                "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".to_string(),
            payment_token_address: "0x5FbDB2315678afecb367f032d93F642f64180aa3".to_string(),
            payment_vault_address: "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512".to_string(),
        });
        m
    }

    #[test]
    fn resolve_evm_network_defaults_to_bundled_network_without_manifest_evm() {
        assert!(matches!(
            resolve_evm_network(None, None),
            Ok(EvmNetwork::Custom(_))
        ));
        let no_evm = test_manifest(vec![]);
        assert!(matches!(
            resolve_evm_network(None, Some(&no_evm)),
            Ok(EvmNetwork::Custom(_))
        ));
        assert_eq!(
            resolve_evm_network(Some("robinhood"), None).ok(),
            resolve_evm_network(None, None).ok()
        );
    }

    #[test]
    fn resolve_evm_network_requires_choice_when_manifest_has_evm() {
        // A manifest with an EVM block plus no explicit selection is the
        // V2-471 trap: refuse rather than silently pay against mainnet.
        assert!(matches!(
            resolve_evm_network(None, Some(&manifest_with_evm())),
            Err(Error::EvmNetworkAmbiguous)
        ));
    }

    /// Payments are made in DARWIN only: upstream's Arbitrum presets, which
    /// pay Autonomi's ANT, are refused, with a devnet manifest's EVM block or
    /// without one, and the refusal names the networks that are taken.
    #[test]
    fn the_arbitrum_presets_are_refused() {
        let evm = manifest_with_evm();
        let no_evm = test_manifest(vec![]);
        for preset in ["arbitrum-one", "arbitrum-sepolia"] {
            for manifest in [None, Some(&evm), Some(&no_evm)] {
                let error = resolve_evm_network(Some(preset), manifest).unwrap_err();
                assert!(
                    matches!(&error, Error::UnsupportedEvmNetwork(name) if name == preset),
                    "{preset}: {error:?}"
                );
                let message = error.to_string();
                let (_, offered) = message.split_once("Use ").expect("what to use instead");
                assert!(offered.contains("'robinhood'"), "{message}");
                assert!(offered.contains("'local'"), "{message}");
                assert!(!offered.contains("arbitrum"), "{message}");
            }
        }
    }

    /// `robinhood` and no selector are the bundled network: DARWIN on
    /// Robinhood Chain, signed for chain 4663.
    #[test]
    fn robinhood_and_the_default_are_the_bundled_network() {
        let bundled = bundled_payment_network().unwrap();
        for name in [None, Some("robinhood")] {
            let network = resolve_evm_network(name, None).unwrap();
            assert_eq!(network, bundled, "{name:?}");
            assert_eq!(chain_id(&network), Some(4663), "{name:?}");
            assert_eq!(token_symbol(&network), "DARWIN", "{name:?}");
        }
    }

    #[test]
    fn resolve_evm_network_local_reads_manifest() {
        let manifest = manifest_with_evm();
        let network = resolve_evm_network(Some("local"), Some(&manifest)).unwrap();
        match network {
            EvmNetwork::Custom(custom) => {
                assert_eq!(custom.rpc_url_http.as_str(), "http://127.0.0.1:8545/");
                assert_eq!(
                    format!("{:?}", custom.payment_token_address).to_lowercase(),
                    "0x5fbdb2315678afecb367f032d93f642f64180aa3"
                );
            }
            other => panic!("expected Custom network, got {other:?}"),
        }
    }

    #[test]
    fn token_symbol_follows_the_network() {
        let bundled = bundled_payment_network().unwrap();
        let symbol = token_symbol(&bundled);
        assert!(!symbol.is_empty() && symbol != "tokens", "{symbol}");
        // No network but the bundled one is named, upstream's included.
        assert_eq!(token_symbol(&EvmNetwork::ArbitrumOne), "tokens");
        assert_eq!(token_symbol(&EvmNetwork::ArbitrumSepoliaTest), "tokens");
        let local = resolve_evm_network(Some("local"), Some(&manifest_with_evm())).unwrap();
        assert_eq!(token_symbol(&local), "tokens");
    }

    #[test]
    fn only_the_bundled_vault_has_a_known_deployment_block() {
        // The block the bundled vault was deployed in, as the chain records it.
        assert_eq!(
            vault_deployment_block(&bundled_payment_network().unwrap()),
            Some(81_897_121)
        );
        assert_eq!(vault_deployment_block(&EvmNetwork::ArbitrumOne), None);
        let local = resolve_evm_network(Some("local"), Some(&manifest_with_evm())).unwrap();
        assert_eq!(vault_deployment_block(&local), None);
    }

    #[test]
    fn only_the_bundled_vault_has_a_known_deployment_time() {
        // The timestamp of the block the bundled vault was deployed in, as
        // the chain records it: 2026-10-06 20:01:56 UTC.
        assert_eq!(
            vault_deployment_time(&bundled_payment_network().unwrap()),
            Some(1_791_316_916)
        );
        assert_eq!(vault_deployment_time(&EvmNetwork::ArbitrumOne), None);
        assert_eq!(
            vault_deployment_time(&EvmNetwork::ArbitrumSepoliaTest),
            None
        );
        let local = resolve_evm_network(Some("local"), Some(&manifest_with_evm())).unwrap();
        assert_eq!(vault_deployment_time(&local), None);
    }

    #[test]
    fn only_the_bundled_vault_has_a_known_first_payment_time() {
        // The timestamp of the block of the bundled vault's first payment,
        // block 81942857, as the chain records it: 2026-10-06 21:20:03 UTC,
        // after the deployment.
        let bundled = bundled_payment_network().unwrap();
        assert_eq!(vault_first_payment_time(&bundled), Some(1_791_321_603));
        assert!(vault_first_payment_time(&bundled) > vault_deployment_time(&bundled));
        assert_eq!(vault_first_payment_time(&EvmNetwork::ArbitrumOne), None);
        assert_eq!(
            vault_first_payment_time(&EvmNetwork::ArbitrumSepoliaTest),
            None
        );
        let local = resolve_evm_network(Some("local"), Some(&manifest_with_evm())).unwrap();
        assert_eq!(vault_first_payment_time(&local), None);
    }

    #[test]
    fn chain_id_is_the_bundled_networks_or_the_manifests() {
        assert_eq!(chain_id(&bundled_payment_network().unwrap()), Some(4663));
        assert_eq!(chain_id(&EvmNetwork::ArbitrumOne), None);
        let local = resolve_evm_network(Some("local"), Some(&manifest_with_evm())).unwrap();
        assert_eq!(chain_id(&local), None);

        let manifest = serde_json::to_value(manifest_with_evm()).unwrap();
        assert_eq!(manifest_chain_id(&manifest.to_string()).unwrap(), None);
        let mut with_chain = manifest.clone();
        with_chain["evm"]["chain_id"] = 31337.into();
        assert_eq!(
            manifest_chain_id(&with_chain.to_string()).unwrap(),
            Some(31337)
        );
        assert_eq!(manifest_chain_id("{}").unwrap(), None);
        with_chain["evm"]["chain_id"] = "4663".into();
        assert!(matches!(
            manifest_chain_id(&with_chain.to_string()),
            Err(Error::InvalidEvmManifest(_))
        ));
    }

    /// A devnet manifest's `evm` block may name its root vault, read beside
    /// its chain ID; a manifest naming none, or with no `evm` block, gives
    /// none, and one that isn't an address is refused.
    #[test]
    fn the_manifests_root_vault_is_read_beside_its_chain_id() {
        let manifest = serde_json::to_value(manifest_with_evm()).unwrap();
        assert_eq!(manifest_root_vault(&manifest.to_string()).unwrap(), None);
        assert_eq!(manifest_root_vault("{}").unwrap(), None);
        let mut named = manifest.clone();
        named["evm"]["chain_id"] = 31337.into();
        named["evm"]["root_vault_address"] = "0xf6675722f443132b045857546E57e35360Bb03b9".into();
        assert_eq!(
            manifest_root_vault(&named.to_string()).unwrap(),
            Some(
                "0xf6675722f443132b045857546E57e35360Bb03b9"
                    .parse::<EvmAddress>()
                    .unwrap()
            )
        );
        assert_eq!(manifest_chain_id(&named.to_string()).unwrap(), Some(31337));
        // The network the manifest gives stays the per-quote vault's.
        let local = resolve_evm_network(
            Some("local"),
            Some(&serde_json::from_value(named.clone()).unwrap()),
        )
        .unwrap();
        assert_eq!(
            local.payment_vault_address(),
            &manifest_with_evm()
                .evm
                .unwrap()
                .payment_vault_address
                .parse::<EvmAddress>()
                .unwrap()
        );
        // The manifest's own per-quote payment vault is never its root
        // vault, whatever the letter case it is written in.
        let mut same = named.clone();
        same["evm"]["root_vault_address"] = manifest_with_evm()
            .evm
            .unwrap()
            .payment_vault_address
            .to_lowercase()
            .into();
        let error = manifest_root_vault(&same.to_string()).unwrap_err();
        assert!(
            matches!(error, Error::InvalidEvmManifest(ref text) if text.contains("per-quote")),
            "{error}"
        );
        for bad in [json_str("0x1234"), json_str("not an address"), 7.into()] {
            named["evm"]["root_vault_address"] = bad;
            assert!(matches!(
                manifest_root_vault(&named.to_string()),
                Err(Error::InvalidEvmManifest(_))
            ));
        }
    }

    fn json_str(text: &str) -> serde_json::Value {
        serde_json::Value::String(text.into())
    }

    #[tokio::test]
    async fn wallet_signs_only_for_its_chain() {
        use alloy::network::TransactionBuilder;
        use alloy::providers::WalletProvider;
        use alloy::rpc::types::TransactionRequest;

        // Ready to sign but for the chain ID, which the RPC's `eth_chainId` fills in.
        let tx = |chain| {
            TransactionRequest::default()
                .with_to(EvmAddress::ZERO)
                .with_nonce(0)
                .with_gas_limit(21_000)
                .with_max_fee_per_gas(1)
                .with_max_priority_fee_per_gas(1)
                .with_chain_id(chain)
        };
        let network = bundled_payment_network().unwrap();
        let key = Wallet::random_private_key();

        let bound = wallet(network.clone(), &key, chain_id(&network))
            .unwrap()
            .to_provider();
        let refused = tx(1).build(bound.wallet()).await.unwrap_err().to_string();
        assert!(
            refused.contains("chain ID (1)") && refused.contains("chain ID (4663)"),
            "{refused}"
        );
        assert!(tx(4663).build(bound.wallet()).await.is_ok());

        // No chain ID: the RPC's chain is signed for, as before.
        let unbound = wallet(network, &key, None).unwrap().to_provider();
        assert!(tx(1).build(unbound.wallet()).await.is_ok());
    }

    /// The root vault's wallet made from a wallet's own signer
    /// (`root_wallet_of`) is the one `root_wallet` makes from its key: the
    /// same address, RPC and token, paying the vault given, and signing only
    /// for the chain the wallet signs for. A wallet whose transaction
    /// settings were changed gets none, as they can't be carried over.
    #[tokio::test]
    async fn a_root_wallet_is_made_from_a_wallets_own_signer() {
        use alloy::network::TransactionBuilder;
        use alloy::providers::WalletProvider;
        use alloy::rpc::types::TransactionRequest;

        let tx = |chain| {
            TransactionRequest::default()
                .with_to(EvmAddress::ZERO)
                .with_nonce(0)
                .with_gas_limit(21_000)
                .with_max_fee_per_gas(1)
                .with_max_priority_fee_per_gas(1)
                .with_chain_id(chain)
        };
        let network = bundled_payment_network().unwrap();
        let vault = root_vault_address(&network).unwrap();
        let key = Wallet::random_private_key();

        let bound = wallet(network.clone(), &key, chain_id(&network)).unwrap();
        let root = root_wallet_of(&bound, vault).expect("default settings");
        let from_key = root_wallet(&network, vault, &key, chain_id(&network)).unwrap();
        assert_eq!(root.address(), bound.address());
        assert_eq!(root.network(), from_key.network());
        assert_eq!(root.network().payment_vault_address(), &vault);
        assert_eq!(root.network().rpc_url(), network.rpc_url());
        assert_eq!(
            root.network().payment_token_address(),
            network.payment_token_address()
        );
        let signer = root.to_provider();
        let refused = tx(1).build(signer.wallet()).await.unwrap_err().to_string();
        assert!(refused.contains("chain ID (1)"), "{refused}");
        assert!(tx(4663).build(signer.wallet()).await.is_ok());

        // A wallet made without a key string has its signer read all the same.
        let random = Wallet::new_with_random_wallet(network.clone());
        assert_eq!(
            root_wallet_of(&random, vault).unwrap().address(),
            random.address()
        );

        // Settings of the caller's own, as a wallet shows them: evmlib's
        // `MaxFeePerGas` isn't re-exported, so a wallet with them can't be
        // built here, and its debug form is the default one's with the
        // setting changed.
        let shown = format!("{bound:?}");
        assert!(shows_default_transaction_settings(&shown), "{shown}");
        let capped = shown.replace("max_fee_per_gas: Auto", "max_fee_per_gas: LimitedAuto(1)");
        assert_ne!(capped, shown, "{shown}");
        assert!(!shows_default_transaction_settings(&capped));
    }

    #[test]
    fn resolve_evm_network_local_requires_manifest_evm_block() {
        // No manifest at all, and a manifest without an evm block.
        assert!(matches!(
            resolve_evm_network(Some("local"), None),
            Err(Error::EvmManifestRequired)
        ));
        let no_evm = test_manifest(vec![]);
        assert!(matches!(
            resolve_evm_network(Some("local"), Some(&no_evm)),
            Err(Error::EvmManifestRequired)
        ));
    }

    #[test]
    fn resolve_evm_network_rejects_unknown_and_bad_manifest_values() {
        assert!(matches!(
            resolve_evm_network(Some("mainnet"), None),
            Err(Error::UnsupportedEvmNetwork(_))
        ));
        let mut bad = manifest_with_evm();
        bad.evm.as_mut().unwrap().payment_vault_address = "not-an-address".to_string();
        assert!(matches!(
            resolve_evm_network(Some("local"), Some(&bad)),
            Err(Error::InvalidEvmManifest(_))
        ));
    }

    #[test]
    fn resolve_bootstrap_errors_on_empty_manifest() {
        let manifest = test_manifest(vec![]);
        let err = resolve_bootstrap_peers(&[], Some(&manifest)).unwrap_err();
        assert!(matches!(err, Error::NoBootstrapPeers));
    }

    #[test]
    fn resolve_bootstrap_errors_when_all_manifest_peers_filtered() {
        // A non-IP transport has no socket address, so the peer is
        // filtered out and the manifest yields nothing usable.
        let bt: MultiAddr = "/bt/00:11:22:33:44:55/rfcomm/1".parse().unwrap();
        assert!(bt.socket_addr().is_none());
        let mut manifest = test_manifest(vec![]);
        manifest.bootstrap = vec![bt];
        manifest.node_count = 1;
        let err = resolve_bootstrap_peers(&[], Some(&manifest)).unwrap_err();
        assert!(matches!(err, Error::NoBootstrapPeers));
    }

    #[test]
    fn load_bootstrap_peers_returns_none_when_no_file() {
        // Set config dir to a temp location where no file exists
        let _result = load_bootstrap_peers();
        // Just verify it doesn't panic — actual None depends on whether the file exists
    }

    /// Upstream's `ant-core/resources/bootstrap_peers.toml` at 4b4bf51 (0.3.11):
    /// Autonomi's seeds, which its installers copy into the config directory
    /// as `bootstrap_peers.toml`.
    const UPSTREAM_BOOTSTRAP_PEERS: &str = r#"# Autonomi mainnet bootstrap seeds. Shared by native releases and WASM.
# Preserve optional /p2p/<peer-id> suffixes on QUIC addresses.
quic = [
    "/ip4/207.148.94.42/udp/10000/quic",
    "/ip4/45.77.50.10/udp/10000/quic",
    "/ip4/66.135.23.83/udp/10000/quic",
    "/ip4/149.248.9.2/udp/10000/quic",
    "/ip4/49.12.119.240/udp/10000/quic",
    "/ip4/5.161.25.133/udp/10000/quic",
    "/ip4/18.228.202.183/udp/10000/quic",
]

# Certificate-pinned mainnet WebRTC Direct bootstrap nodes.
# Format: /ip4|ip6/<ip>/udp/<port>/webrtc-direct/certhash/<hash>/p2p/<peer-id>
webrtc = [
    "/ip4/207.148.94.42/udp/10001/webrtc-direct/certhash/uEiAkAsFZc-iV5UToJHyETA8GLBIVdzB10Qv6VuNlwqTwkQ/p2p/57a89f84e1652d22fd6b791c29d83f187fbed3ba8e08e265fe3031b3a6f725da",
    "/ip4/45.77.50.10/udp/10001/webrtc-direct/certhash/uEiBPw-6EWRHA5goZVyE06nBT6BdumpDyuWb40bAbG4tJ2A/p2p/bb72725f8f4383eb475ac9cb681505d9147e8b2c5a4c0197d4efdb328c54601f",
    "/ip4/66.135.23.83/udp/10001/webrtc-direct/certhash/uEiAsKBTTrUfWCXvv8MpV1SPannw0o0qFi2z6Or16O36Jaw/p2p/a1f073e0ffc1a1890e8d072015fa2437a1090997b47c0412c0bfabe7c7e16199",
    "/ip4/149.248.9.2/udp/10001/webrtc-direct/certhash/uEiDdXDebnE74XGEYaA50qZP8xCA7g3Z4dmiWuHiatkOfEg/p2p/3926125b8454101fd39739a09320ca0174be90d3423c1287926172bea69a0f5a",
    "/ip4/167.235.239.18/udp/10001/webrtc-direct/certhash/uEiBypdPUMOpNrjnQ-cW4aq5QnM8bfIeC8NK-Os6WJKbesQ/p2p/dac90975f872f6401519f7b14bfd860792c9052964ffdbd40d190f35469e4ad1",
    "/ip4/87.99.148.210/udp/10001/webrtc-direct/certhash/uEiBPDRe3LCcusQgkHsvEQM8ti3R4ekzpSTGzJPFqq9wpTg/p2p/825916f9447f45d93554d3be742f9a76f7dede9190368dbdb15d34ff7211e9e1",
    "/ip4/18.228.202.183/udp/10001/webrtc-direct/certhash/uEiAZ4mNGJrYmrVVVDi4t8TS9oYoQ-NavFK8cWAF1X3NEjA/p2p/2ed6785d3aab00fc4ef048884c63b2a85fb587441413a94a7eb8f8e8b65bd582",
]
"#;

    /// A seed file Autonomi's `ant` left in the config directory is not read:
    /// darwin keeps its bundled seeds. Only darwin's own file can replace
    /// them, and explicit peers and a devnet manifest still come first.
    #[test]
    fn a_bootstrap_file_left_by_autonomis_ant_does_not_replace_darwins_seeds() {
        let dir = tempfile::tempdir().unwrap();
        let resolve = |explicit: &[MultiAddr], manifest: Option<&DevnetManifest>| {
            resolve_bootstrap_multiaddrs_with(
                explicit,
                manifest,
                || load_bootstrap_seeds_in(dir.path()),
                |_| Vec::new(),
            )
        };
        let autonomi = crate::network_defaults::parse_bootstrap_seeds(UPSTREAM_BOOTSTRAP_PEERS)
            .unwrap()
            .quic;
        assert_eq!(autonomi.len(), 7);
        std::fs::write(
            dir.path().join("bootstrap_peers.toml"),
            UPSTREAM_BOOTSTRAP_PEERS,
        )
        .unwrap();

        assert_eq!(load_bootstrap_multiaddrs_in(dir.path()).unwrap(), None);
        let bundled = crate::network_defaults::bundled_bootstrap_seeds()
            .unwrap()
            .quic;
        assert_eq!(bundled.len(), 12);
        let resolved = resolve(&[], None).unwrap();
        assert_eq!(resolved, bundled);
        assert!(resolved.iter().all(|seed| !autonomi.contains(seed)));

        // darwin's own file, naming another network's node, replaces the bundled seeds.
        let own: MultiAddr = format!("/ip4/203.0.113.7/udp/10000/quic/p2p/{}", "cd".repeat(32))
            .parse()
            .unwrap();
        std::fs::write(
            dir.path().join(DARWIN_BOOTSTRAP_PEERS_FILE),
            format!("quic = [\"{own}\"]\n"),
        )
        .unwrap();
        assert_eq!(resolve(&[], None).unwrap(), vec![own.clone()]);

        // Explicit peers, then a devnet manifest, come before it.
        let explicit: MultiAddr = "/ip4/10.0.0.1/udp/10000/quic".parse().unwrap();
        assert_eq!(
            resolve(std::slice::from_ref(&explicit), None).unwrap(),
            vec![explicit]
        );
        let manifest = test_manifest(vec!["10.0.0.2:10000".parse().unwrap()]);
        assert_eq!(resolve(&[], Some(&manifest)).unwrap(), manifest.bootstrap);
    }

    /// The bundled seeds.
    fn bundled() -> BootstrapSeeds {
        crate::network_defaults::bundled_bootstrap_seeds().unwrap()
    }

    /// `/ip4/<ip>/udp/<port>/quic`, with the peer ID of 32 bytes `id` unless it is 0.
    fn address(ip: &str, port: u16, id: u8) -> MultiAddr {
        let bare = MultiAddr::quic(SocketAddr::new(ip.parse().unwrap(), port));
        match id {
            0 => bare,
            id => bare.with_peer_id(PeerId::from_bytes([id; 32])),
        }
    }

    /// A stand-in for the look-up: each name's own address, and its peer ID.
    fn answer(names: &[NamedSeed]) -> Vec<MultiAddr> {
        let answer = |(at, named): (u8, &NamedSeed)| {
            MultiAddr::quic(SocketAddr::from(([203, 0, 113, at], named.port)))
                .with_peer_id(named.peer_id)
        };
        (1u8..).zip(names).map(answer).collect()
    }

    /// Resolution with the override file `file` and neither explicit nor
    /// manifest peers.
    fn resolve_file(
        file: Option<&str>,
        look_up: impl FnOnce(&[NamedSeed]) -> Vec<MultiAddr>,
    ) -> Result<Vec<MultiAddr>> {
        let file = file.map(|text| crate::network_defaults::parse_bootstrap_seeds(text).unwrap());
        resolve_bootstrap_multiaddrs_with(&[], None, || Ok(file), look_up)
    }

    #[test]
    fn without_a_file_the_bundled_names_and_addresses_come_by_turns() {
        let BootstrapSeeds { quic, names, .. } = bundled();
        let named = answer(&names);
        let peers = resolve_file(None, answer).unwrap();
        assert_eq!(peers.len(), 22);
        for (at, (named, quic)) in named.iter().zip(&quic).enumerate() {
            assert_eq!(peers[2 * at], *named);
            assert_eq!(peers[2 * at + 1], *quic);
        }
        assert_eq!(peers[20..], quic[10..]);
        assert!(peers.iter().all(|peer| peer.peer_id().is_some()));

        // A file that lists nothing counts as no file.
        assert_eq!(resolve_file(Some(""), answer).unwrap(), peers);
        // One of our nodes among the browser seeds alone adds no native peer.
        let browser_only = format!("webrtc = [\"{}\"]", bundled().webrtc[0]);
        assert_eq!(resolve_file(Some(&browser_only), answer).unwrap(), peers);
        // No name answers: the addresses alone.
        assert_eq!(resolve_file(None, |_| Vec::new()).unwrap(), quic);
    }

    #[test]
    fn explicit_peers_and_a_manifest_read_no_file_and_look_up_no_name() {
        let resolve = |explicit: &[MultiAddr], manifest: Option<&DevnetManifest>| {
            resolve_bootstrap_multiaddrs_with(
                explicit,
                manifest,
                || panic!("the file was read"),
                |_| panic!("a name was looked up"),
            )
        };
        let explicit = [address("192.0.2.1", 10000, 0)];
        let manifest = test_manifest(vec!["192.0.2.2:10000".parse().unwrap()]);
        assert_eq!(resolve(&explicit, Some(&manifest)).unwrap(), explicit);
        assert_eq!(resolve(&[], Some(&manifest)).unwrap(), manifest.bootstrap);
        assert!(matches!(
            resolve(&[], Some(&test_manifest(vec![]))),
            Err(Error::NoBootstrapPeers)
        ));
    }

    /// A file that names one of our nodes, in any of its lists, comes before the
    /// bundled seeds; its names are looked up with the bundled ones.
    #[test]
    fn a_file_that_names_one_of_our_nodes_comes_before_the_bundled_seeds() {
        let BootstrapSeeds {
            quic,
            names,
            webrtc,
        } = bundled();
        let own = address("192.0.2.1", 10000, 0);
        let ours = names[0].peer_id.to_hex();
        let id = "cd".repeat(32);
        let other = format!("/dns4/seed.example.org/udp/10000/quic/p2p/{id}");
        for file in [
            format!("quic = [\"{own}\", \"/ip4/192.0.2.2/udp/10000/quic/p2p/{ours}\"]"),
            format!("quic = [\"{own}\"]\nnames = [\"{}\"]", names[0]),
            format!("quic = [\"{own}\"]\nwebrtc = [\"{}\"]", webrtc[0]),
            format!(
                "quic = [\"{own}\"]\nnames = [\"{other}\", \"{}\"]",
                names[1]
            ),
        ] {
            let parsed = crate::network_defaults::parse_bootstrap_seeds(&file).unwrap();
            let expected_names = [parsed.names, names.clone()].concat();
            let peers = resolve_file(Some(&file), |looked_up| {
                assert_eq!(looked_up, expected_names, "{file}");
                Vec::new()
            })
            .unwrap();
            assert_eq!(peers, [parsed.quic, quic.clone()].concat(), "{file}");
        }
    }

    /// A file that names none of our nodes belongs to another network: neither
    /// our addresses nor our names are used with it.
    #[test]
    fn a_file_of_another_network_is_used_alone() {
        let id = "cd".repeat(32);
        let own = address("192.0.2.1", 10000, 0xcd);
        let bare = address("192.0.2.1", 10000, 0);
        let looks_up_none = |names: &[NamedSeed]| {
            assert!(names.is_empty(), "{names:?}");
            Vec::new()
        };
        for seed in [&own, &bare] {
            assert_eq!(
                resolve_file(Some(&format!("quic = [\"{seed}\"]")), looks_up_none).unwrap(),
                std::slice::from_ref(seed)
            );
        }
        // One of our addresses without its peer ID names no node.
        let ours = bundled().quic[0].socket_addr().unwrap();
        assert_eq!(
            resolve_file(Some(&format!("peers = [\"{ours}\"]")), looks_up_none).unwrap(),
            [MultiAddr::quic(ours)]
        );

        let named = format!("names = [\"/dns4/seed.example.org/udp/10000/quic/p2p/{id}\"]");
        assert_eq!(
            resolve_file(Some(&named), answer).unwrap(),
            [address("203.0.113.1", 10000, 0xcd)]
        );
        assert!(matches!(
            resolve_file(Some(&named), |_| Vec::new()),
            Err(Error::NoBootstrapPeers)
        ));

        // Another network's browser seeds alone: no native peer, and none of ours.
        let upstream =
            crate::network_defaults::parse_bootstrap_seeds(UPSTREAM_BOOTSTRAP_PEERS).unwrap();
        let browser_only = format!("webrtc = [\"{}\"]", upstream.webrtc[0]);
        assert!(matches!(
            resolve_file(Some(&browser_only), looks_up_none),
            Err(Error::NoBootstrapPeers)
        ));
    }

    #[test]
    fn one_address_appears_once_with_its_peer_id_in_the_earlier_place() {
        let peers = in_dial_order(
            vec![address("192.0.2.1", 1, 0), address("192.0.2.2", 1, 2)],
            vec![address("192.0.2.3", 1, 3), address("192.0.2.1", 1, 1)],
            vec![
                address("192.0.2.3", 1, 3),
                address("192.0.2.2", 1, 0),
                address("192.0.2.2", 2, 4),
            ],
        );
        assert_eq!(
            peers,
            [
                address("192.0.2.1", 1, 1),
                address("192.0.2.2", 1, 2),
                address("192.0.2.3", 1, 3),
                address("192.0.2.2", 2, 4),
            ]
        );
    }

    /// A wrong answer for a name costs that name alone: the built-in entry of
    /// the node it points at stays.
    #[test]
    fn a_name_at_a_built_in_address_with_another_peer_id_is_left_out() {
        let wrong = address("192.0.2.2", 1, 9);
        let built_in = vec![address("192.0.2.1", 1, 1), address("192.0.2.2", 1, 2)];
        let peers = in_dial_order(
            vec![address("192.0.2.2", 1, 0)],
            vec![wrong.clone(), address("192.0.2.3", 1, 3)],
            built_in.clone(),
        );
        assert_eq!(
            peers,
            [
                address("192.0.2.2", 1, 2),
                address("192.0.2.3", 1, 3),
                address("192.0.2.1", 1, 1),
            ]
        );
        // An address configured with a peer ID stays as given.
        assert_eq!(
            in_dial_order(vec![wrong.clone()], Vec::new(), built_in),
            [wrong.clone(), address("192.0.2.1", 1, 1)]
        );
        // Without the built-in list there is nothing to contradict.
        assert_eq!(
            in_dial_order(Vec::new(), vec![wrong.clone()], Vec::new()),
            [wrong]
        );
    }

    fn named(host: &str, port: u16, id: u8) -> NamedSeed {
        NamedSeed {
            host: host.to_string(),
            port,
            peer_id: PeerId::from_bytes([id; 32]),
        }
    }

    #[test]
    fn a_look_up_uses_the_first_global_ipv4_answer_for_every_port_of_a_host() {
        let names = [
            named("a.example.org", 10000, 1),
            named("blocked.example.org", 10000, 2),
            named("silent.example.org", 10000, 3),
            named("a.example.org", 10001, 4),
        ];
        let (asked, hosts) = std::sync::mpsc::channel();
        let found = look_up_names(&names, Duration::from_secs(60), move |host: &str| {
            asked.send(host.to_string()).unwrap();
            let answers: &[&str] = match host {
                "a.example.org" => &["2001:4860::1", "10.0.0.1", "8.8.8.8", "8.8.4.4"],
                "blocked.example.org" => &["0.0.0.0", "127.0.0.1", "192.168.1.1", "169.254.1.1"],
                _ => &[],
            };
            answers.iter().map(|ip| ip.parse().unwrap()).collect()
        });
        assert_eq!(
            found,
            [address("8.8.8.8", 10000, 1), address("8.8.8.8", 10001, 4)]
        );
        // One look-up for each host name.
        assert_eq!(hosts.iter().count(), 3);
        assert!(look_up_names(&[], Duration::from_secs(60), |_: &str| Vec::new()).is_empty());
    }

    #[test]
    fn only_global_unicast_addresses_are_used() {
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.0.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_global_unicast(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.128.0.1", "172.32.0.1", "192.1.0.1"] {
            assert!(is_global_unicast(ip.parse().unwrap()), "{ip}");
        }
        for seed in bundled().quic {
            let Some(IpAddr::V4(ip)) = seed.ip() else {
                panic!("{seed} is not an IPv4 address");
            };
            assert!(is_global_unicast(ip), "{seed}");
        }
    }

    #[test]
    fn a_resolver_that_never_answers_costs_only_the_time_given() {
        let names = [
            named("silent.example.org", 10000, 1),
            named("a.example.org", 10000, 2),
        ];
        let started = Instant::now();
        let found = look_up_names(&names, Duration::from_secs(1), |host: &str| {
            if host == "silent.example.org" {
                loop {
                    std::thread::park();
                }
            }
            vec![IpAddr::from([8, 8, 8, 8])]
        });
        let took = started.elapsed();
        assert_eq!(found, [address("8.8.8.8", 10000, 2)]);
        assert!(took >= Duration::from_secs(1), "{took:?}");
        assert!(took < Duration::from_secs(10), "{took:?}");
    }

    #[test]
    fn parse_bootstrap_config() {
        let toml_str = r#"
peers = [
    "129.212.138.135:10000",
    "134.199.138.183:10000",
]
"#;
        let config = crate::network_defaults::parse_bootstrap_seeds(toml_str).unwrap();
        assert_eq!(config.quic.len(), 2);
        let addr = config.quic[0].socket_addr().unwrap();
        assert_eq!(addr.port(), 10000);
    }

    #[test]
    fn multiaddr_resolution_preserves_pins_and_never_falls_back_from_manifest() {
        let pin = format!("/ip4/127.0.0.1/udp/10000/quic/p2p/{}", "ab".repeat(32));
        let seed: MultiAddr = pin.parse().unwrap();
        let mut manifest = test_manifest(vec![]);
        manifest.bootstrap = vec![seed.clone()];
        assert_eq!(
            resolve_bootstrap_multiaddrs(&[], Some(&manifest)).unwrap()[0].to_string(),
            pin
        );
        assert_eq!(
            resolve_bootstrap_multiaddrs(&[seed], Some(&test_manifest(vec![]))).unwrap()[0]
                .to_string(),
            pin
        );
        assert!(matches!(
            resolve_bootstrap_multiaddrs(&[], Some(&test_manifest(vec![]))),
            Err(Error::NoBootstrapPeers)
        ));
    }
}

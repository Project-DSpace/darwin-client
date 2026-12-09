//! Cross-platform Autonomi client logic and browser bindings.
//!
//! The manifest, protocol, payment, and immutable-data modules are portable
//! Rust shared by native clients and the browser WASM package. The
//! `browser-wasm` feature additionally provides the `web-sys` WebRTC Direct
//! host adapter. Higher-level browser integration is owned by the companion
//! `ant-client-browser-sdk` project.

pub mod file_manifest;
pub mod manifest;
pub mod payment;
mod payment_mode;
#[cfg(any(all(target_arch = "wasm32", feature = "browser-wasm"), test))]
mod peer_records;
pub mod protocol;

pub use manifest::{
    parse_browser_manifest, validate_browser_payment_network, BrowserManifest,
    BrowserManifestEndpoint, PublicFileDescriptor, BROWSER_MANIFEST_VERSION,
};
pub use payment::{storage_payment_total, verify_storage_quote, VerifiedStorageQuote};
pub use protocol::{
    parse_webrtc_direct_multiaddr, BrowserPaymentNetwork, BrowserQuoteArtifact,
    WebRtcDirectEndpoint, BROWSER_PROTOCOL_NAME, BROWSER_PROTOCOL_VERSION,
    WEBRTC_DIRECT_DATA_CHANNEL,
};

#[cfg(all(target_arch = "wasm32", feature = "browser-wasm"))]
mod wasm_transport;

use bytes::Bytes;
use self_encryption::{ChunkInfo, DataMap, EncryptedChunk};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Maximum file size (1 GB decimal) of `encryptPublicFile`
/// ([`encrypt_public_file`]), which holds the whole file and its encrypted
/// records in memory, and of the staged public upload
/// (`uploadStagedPublicFile`).
///
/// `BrowserFileEncryptor` has no such limit. It reads a file through a worker a
/// chunk at a time and holds a few chunks at once, so a file of any size a
/// JavaScript number states exactly (a safe integer) is encrypted. Its memory
/// increases with the chunk count only: self_encryption allocates its chunk
/// tables at the start and refuses a size whose tables cannot be allocated, and
/// the encryptor adds a description of each record it makes, about 100 bytes.
/// The staged public upload refuses its output for a file of more than this
/// limit. Downloads are not limited by this constant either: a complete
/// download needs one buffer of the file's size, while `pipeTo` and range
/// reads hold a bounded amount of plaintext.
pub const MAX_BROWSER_FILE_BYTES: usize = 1_000_000_000;

/// Refuses a public file of more than [`MAX_BROWSER_FILE_BYTES`], the limit of
/// `encryptPublicFile` and of the staged public upload, and names the limit.
fn check_public_file_size(size: u64) -> Result<(), String> {
    if size > MAX_BROWSER_FILE_BYTES as u64 {
        return Err(format!(
            "public browser uploads are limited to {MAX_BROWSER_FILE_BYTES} bytes; the file has {size} bytes"
        ));
    }
    Ok(())
}

/// One native self-encryption chunk descriptor exposed to the browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserChunkInfo {
    /// Zero-based chunk index.
    pub index: usize,
    /// BLAKE3 address of the encrypted record.
    pub dst_hash: String,
    /// BLAKE3 hash of the plaintext chunk.
    pub src_hash: String,
    /// Plaintext chunk size.
    pub src_size: usize,
}

/// One content-addressed record ready for network upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserRecord {
    /// Lowercase hexadecimal BLAKE3 record address.
    pub address: String,
    /// Raw record bytes. `serde_bytes` maps this to `Uint8Array` in WASM.
    #[serde(with = "serde_bytes")]
    pub content: Vec<u8>,
}

/// Metadata for a content-addressed record staged outside WASM memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserRecordInfo {
    /// Lowercase hexadecimal BLAKE3 record address.
    pub address: String,
    /// Raw record size in bytes.
    pub size: usize,
}

/// Result of streaming self-encryption whose record bytes live in browser storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserStagedFile {
    /// Display filename supplied by the selected browser `File`.
    pub name: String,
    /// Browser MIME type, or `application/octet-stream` when none was supplied.
    pub content_type: String,
    /// Public DataMap record address.
    pub address: String,
    /// Whole-file plaintext BLAKE3 hash.
    #[serde(default)]
    pub blake3: String,
    /// Plaintext file size.
    #[serde(default)]
    pub size: u64,
    /// Serialized public DataMap size.
    #[serde(default)]
    pub data_map_size: usize,
    /// Native root DataMap chunk descriptors.
    #[serde(default)]
    pub chunks: Vec<BrowserChunkInfo>,
    /// Staged encrypted records followed by the public DataMap record.
    pub records: Vec<BrowserRecordInfo>,
}

/// Result of native public-file self-encryption for a browser upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserEncryptedFile {
    /// Public DataMap record address.
    pub address: String,
    /// Whole-file plaintext BLAKE3 hash.
    pub blake3: String,
    /// Serialized public DataMap size.
    pub data_map_size: usize,
    /// Native root DataMap chunk descriptors.
    pub chunks: Vec<BrowserChunkInfo>,
    /// Encrypted data records followed by the public DataMap record.
    pub records: Vec<BrowserRecord>,
}

/// Browser immutable-data processing error.
#[derive(Debug, thiserror::Error)]
pub enum BrowserError {
    /// Input did not satisfy the browser API limits.
    #[error("invalid browser data: {0}")]
    Invalid(String),
    /// Native self-encryption failed.
    #[error("self-encryption failed: {0}")]
    SelfEncryption(String),
    /// Public DataMap encoding or decoding failed.
    #[error("DataMap serialization failed: {0}")]
    DataMap(String),
    /// An envelope's payment record could not be read, revealed or opened.
    #[error("envelope record: {0}")]
    Record(String),
}

/// BLAKE3-address bytes using the same lowercase hexadecimal representation as
/// the native chunk protocol.
#[must_use]
pub fn content_address(content: &[u8]) -> String {
    hex::encode(ant_protocol::compute_address(content))
}

/// Verify raw record bytes against a lowercase or uppercase hexadecimal BLAKE3
/// address.
pub fn verify_record(address: &str, content: &[u8]) -> Result<(), BrowserError> {
    let expected = address.strip_prefix("0x").unwrap_or(address);
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BrowserError::Invalid(
            "record address must be 32 hexadecimal bytes".to_string(),
        ));
    }
    let mut address = [0; 32];
    hex::decode_to_slice(expected, &mut address)
        .map_err(|e| BrowserError::Invalid(e.to_string()))?;
    crate::record::verify(&address, content).map_err(BrowserError::Invalid)
}

/// Encrypt a complete public file with the native `self_encryption 0.36`
/// implementation and append its MessagePack DataMap as a public record.
pub fn encrypt_public_file(content: &[u8]) -> Result<BrowserEncryptedFile, BrowserError> {
    if content.len() < self_encryption::MIN_ENCRYPTABLE_BYTES {
        return Err(BrowserError::Invalid(format!(
            "self-encryption requires at least {} bytes",
            self_encryption::MIN_ENCRYPTABLE_BYTES
        )));
    }
    check_public_file_size(content.len() as u64).map_err(BrowserError::Invalid)?;

    let whole_file_hash = blake3::hash(content).to_hex().to_string();
    let (published_data_map, encrypted_chunks) =
        self_encryption::encrypt(Bytes::copy_from_slice(content))
            .map_err(|error| BrowserError::SelfEncryption(error.to_string()))?;
    let root_data_map = {
        let encrypted_by_address = encrypted_chunks
            .iter()
            .map(|chunk| {
                (
                    ant_protocol::compute_address(&chunk.content),
                    &chunk.content,
                )
            })
            .collect::<std::collections::HashMap<_, _>>();
        let mut get_local_chunk = |address: self_encryption::XorName| {
            encrypted_by_address
                .get(&address.0)
                .map(|content| (*content).clone())
                .ok_or_else(|| {
                    self_encryption::Error::Generic(format!(
                        "self-encryption output omitted DataMap chunk {}",
                        hex::encode(address.0)
                    ))
                })
        };
        self_encryption::get_root_data_map(published_data_map.clone(), &mut get_local_chunk)
            .map_err(|error| BrowserError::SelfEncryption(error.to_string()))?
    };
    let chunks = chunk_infos(&root_data_map);

    let mut records: Vec<BrowserRecord> = encrypted_chunks
        .into_iter()
        .map(|chunk| BrowserRecord {
            address: content_address(&chunk.content),
            content: chunk.content.to_vec(),
        })
        .collect();
    let (address, encoded_data_map) =
        crate::client_engine::files::public_map_record(&published_data_map)
            .map_err(BrowserError::DataMap)?;
    let address = hex::encode(address);
    let data_map_size = encoded_data_map.len();
    records.push(BrowserRecord {
        address: address.clone(),
        content: encoded_data_map.to_vec(),
    });

    Ok(BrowserEncryptedFile {
        address,
        blake3: whole_file_hash,
        data_map_size,
        chunks,
        records,
    })
}

/// The data map the record at a public file's address holds: a plain data
/// map, or one in an envelope (version 1 or 2), through the native client's
/// shared decode path. A private file's envelope withholds its data map, and
/// the error says so.
fn decode_address_record(content: &[u8]) -> Result<DataMap, BrowserError> {
    crate::client_engine::files::decode_map_record(content)
        .map_err(|error| BrowserError::DataMap(error.to_string()))
}

/// Decode and normalize a native public DataMap: the record at a public
/// file's address, a plain data map or an envelope holding one.
pub fn decode_public_data_map(content: &[u8]) -> Result<Vec<BrowserChunkInfo>, BrowserError> {
    let data_map = decode_address_record(content)?;
    Ok(chunk_infos(&data_map))
}

/// Reconstruct a public file with native self-encryption after verifying every
/// encrypted record against its DataMap destination address. The DataMap
/// record is the one at the file's address: a plain data map or an envelope
/// holding one.
pub fn decrypt_public_file(
    data_map_content: &[u8],
    encrypted_contents: &[Vec<u8>],
) -> Result<Vec<u8>, BrowserError> {
    let data_map = decode_address_record(data_map_content)?;
    let available = encrypted_contents
        .iter()
        .map(|content| ant_protocol::compute_address(content))
        .collect::<HashSet<_>>();
    for info in data_map.infos() {
        if !available.contains(&info.dst_hash.0) {
            return Err(BrowserError::Invalid(format!(
                "record set does not contain DataMap chunk {}; a record may be missing or corrupt",
                hex::encode(info.dst_hash.0)
            )));
        }
    }
    let encrypted_chunks = encrypted_contents
        .iter()
        .map(|content| EncryptedChunk {
            content: Bytes::copy_from_slice(content),
        })
        .collect::<Vec<_>>();
    self_encryption::decrypt(&data_map, &encrypted_chunks)
        .map(|bytes| bytes.to_vec())
        .map_err(|error| BrowserError::SelfEncryption(error.to_string()))
}

/// The salted hash a private file's envelope holds: BLAKE3 of the 32-byte
/// `salt` followed by `data_map` ([`ant_listings::salted_hash`]).
///
/// `data_map` is the file's data map exactly as
/// [`ant_listings::encode_data_map`] writes it, the only bytes a reveal of
/// the envelope accepts; other bytes are refused, so no envelope is paid for
/// that can never be revealed. For a file encrypted with
/// `BrowserFileEncryptor` (or [`encrypt_public_file`]), those bytes are the
/// content of its last record: the public data-map record, whose content is
/// `encode_data_map` of the published data map. A private upload keeps those
/// bytes as its data map and does not send that record, since storing it
/// lets anyone with its address read the file.
pub fn salted_hash(salt: &[u8], data_map: &[u8]) -> Result<[u8; 32], BrowserError> {
    let salt = record_salt(salt)?;
    crate::client_engine::files::decode_canonical_map(data_map).map_err(BrowserError::DataMap)?;
    Ok(ant_listings::salted_hash(&salt, data_map))
}

/// An envelope's payment record (the hex text of
/// [`ant_listings::EnvelopeProof::to_hex`], as an upload's `.record` holds
/// it) with the private file's data map and salt added
/// ([`ant_listings::EnvelopeProof::with_reveal`]), as hex text. The data map
/// is the bytes [`salted_hash`] was given: for a file encrypted with
/// `BrowserFileEncryptor`, the content of its last record, the public
/// data-map record, which a private upload keeps and does not send.
///
/// The result is the record a native private upload gives. It opens the
/// file: whoever holds it can read the file.
pub fn reveal_record(record: &str, data_map: &[u8], salt: &[u8]) -> Result<String, BrowserError> {
    let salt = record_salt(salt)?;
    ant_listings::EnvelopeProof::from_hex(record)
        .and_then(|record| record.with_reveal(data_map.to_vec(), salt))
        .and_then(|record| record.to_hex())
        .map_err(|error| BrowserError::Record(error.to_string()))
}

/// The records body of `pieces`, in the order given, as
/// [`crate::data::write_records_body`] writes it: for each piece, its length
/// as a 4-byte big-endian number, then its bytes. The bodies of consecutive
/// groups of pieces, joined in order, are the body of all those pieces, so a
/// page writes the body of a large file a few pieces at a time.
///
/// For a private file encrypted with `BrowserFileEncryptor`, the pieces are
/// the contents of its records before the last one. The last record, the
/// public data-map record, is exactly a data map, and the writer refuses it,
/// as it refuses an empty piece and a piece of more than
/// [`ant_protocol::MAX_CHUNK_SIZE`] bytes. The error names the piece by its
/// number in `pieces`, from 1, and no bytes are returned. No pieces give no
/// bytes. A body larger than the memory available gives an error.
pub fn records_part<P: AsRef<[u8]>>(
    pieces: impl IntoIterator<Item = P>,
) -> Result<Vec<u8>, BrowserError> {
    let mut body = RecordsBody(Vec::new());
    crate::data::write_records_body(&mut body, pieces).map_err(records_error)?;
    Ok(body.0)
}

/// A records body as [`records_part`] writes it. Memory for each write is
/// reserved before its bytes are copied, so a body larger than the memory
/// available gives an error, not an abort.
struct RecordsBody(Vec<u8>);

impl std::io::Write for RecordsBody {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .try_reserve(bytes.len())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::OutOfMemory, error))?;
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The browser error for an error from the records body's writer, with the
/// writer's reason as it is.
fn records_error(error: crate::data::error::Error) -> BrowserError {
    match error {
        crate::data::error::Error::InvalidData(reason) => BrowserError::Invalid(reason),
        other => BrowserError::Invalid(other.to_string()),
    }
}

/// The data map an envelope's payment record gives, in the bytes
/// [`ant_listings::encode_data_map`] writes (what `downloadPrivateFile`
/// takes): the envelope's own data map, or the revealed one of a private
/// file ([`crate::data::proof_data_map`]). A private file's record that is
/// not revealed gives no data map: the error says so. The record's payment is
/// not checked.
pub fn record_data_map(record: &str) -> Result<Vec<u8>, BrowserError> {
    let record = ant_listings::EnvelopeProof::from_hex(record)
        .map_err(|error| BrowserError::Record(error.to_string()))?;
    let data_map = crate::data::proof_data_map(&record).map_err(BrowserError::Record)?;
    ant_listings::encode_data_map(&data_map)
        .map_err(|error| BrowserError::DataMap(error.to_string()))
}

fn record_salt(salt: &[u8]) -> Result<ant_listings::Salt, BrowserError> {
    <ant_listings::Salt>::try_from(salt).map_err(|_| {
        BrowserError::Invalid(format!(
            "the salt must be {} bytes, not {}",
            ant_listings::SALT_LEN,
            salt.len()
        ))
    })
}

fn chunk_infos(data_map: &DataMap) -> Vec<BrowserChunkInfo> {
    data_map.infos().iter().map(browser_chunk_info).collect()
}

fn browser_chunk_info(info: &ChunkInfo) -> BrowserChunkInfo {
    BrowserChunkInfo {
        index: info.index,
        dst_hash: hex::encode(info.dst_hash.0),
        src_hash: hex::encode(info.src_hash.0),
        src_size: info.src_size,
    }
}

#[cfg(all(target_arch = "wasm32", feature = "browser-wasm"))]
mod wasm {
    use super::file_manifest::{struct_fields, ManifestInput, TorrentInput, TORRENT_FIELD};
    use super::manifest::parse_browser_manifest;
    use super::payment::{payment_quote_hash, verify_storage_quote, BrowserQuoteArtifact};
    use super::protocol::{
        ice_password_from_sdp, parse_response_frame, parse_webrtc_direct_multiaddr,
        server_answer_sdp, v2_server_ice_credential, BrowserEndpointInput,
    };
    use super::wasm_transport::{reject_unknown_keys, safe_integer};
    use super::{
        chunk_infos, content_address, decrypt_public_file, encrypt_public_file, verify_record,
        BrowserLinkView, BrowserManifestView, BrowserRecord, BrowserRecordInfo, BrowserStagedFile,
    };
    use ant_protocol::transport::{
        run_iterative_lookup, IterativeLookup, LookupConfig, LookupKey, LookupNode, LookupQuery,
        LookupQueryOutcome,
    };
    use bytes::Bytes;
    use js_sys::{Array, Function, Promise, Uint8Array};
    use serde::{Deserialize, Serialize};
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::rc::Rc;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;

    #[derive(Debug, Serialize)]
    struct BrowserSessionDescription {
        #[serde(rename = "type")]
        description_type: &'static str,
        sdp: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(untagged)]
    enum BrowserLookupEndpoint {
        Structured { multiaddr: String },
        Multiaddr(String),
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct BrowserLookupNode {
        peer_id: String,
        #[serde(default)]
        native_addresses: Vec<String>,
        #[serde(default)]
        reliability: f64,
        #[serde(default)]
        webrtc_direct: Option<BrowserLookupEndpoint>,
    }

    #[derive(Debug, Serialize)]
    struct BrowserLookupBatch {
        target: String,
        count: usize,
        iteration: usize,
        candidates: Vec<BrowserLookupNode>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum BrowserLookupQueryOutcome {
        Succeeded {
            responder: String,
            #[serde(default)]
            candidates: Vec<BrowserLookupNode>,
        },
        Failed {
            responder: String,
        },
        Unresponsive {
            responder: String,
        },
    }

    #[derive(Debug, Clone)]
    struct BrowserLookupCandidate {
        peer_id: LookupKey,
        wire: BrowserLookupNode,
    }

    impl LookupNode for BrowserLookupCandidate {
        fn lookup_peer_id(&self) -> LookupKey {
            self.peer_id
        }
    }

    impl BrowserLookupCandidate {
        fn parse(mut wire: BrowserLookupNode) -> Result<Self, JsValue> {
            let peer_id = parse_lookup_key(&wire.peer_id, "peer ID")?;
            wire.peer_id = hex::encode(peer_id);
            Ok(Self { peer_id, wire })
        }
    }

    /// Shared Saorsa iterative lookup state driven by browser WebRtcDirect.
    #[wasm_bindgen(js_name = BrowserIterativeLookup)]
    pub struct BrowserIterativeLookup {
        lookup: IterativeLookup<BrowserLookupCandidate>,
        known_endpoints: HashMap<LookupKey, BrowserLookupEndpoint>,
    }

    #[wasm_bindgen(js_class = BrowserIterativeLookup)]
    impl BrowserIterativeLookup {
        /// Construct a browser lookup using the same scheduler as native QUIC.
        #[wasm_bindgen(constructor)]
        pub fn new(
            target: &str,
            count: usize,
            alpha: usize,
            max_iterations: usize,
        ) -> Result<Self, JsValue> {
            let target = parse_lookup_key(target, "lookup target")?;
            let config = LookupConfig {
                count,
                alpha,
                max_iterations,
                ..LookupConfig::saorsa(count)
            };
            let lookup = IterativeLookup::new(target, config)
                .map_err(|error| JsValue::from_str(&error.to_string()))?;
            Ok(Self {
                lookup,
                known_endpoints: HashMap::new(),
            })
        }

        /// Add validated bootstrap or FIND_NODE candidates.
        #[wasm_bindgen(js_name = addCandidates)]
        pub fn add_candidates(&mut self, nodes: JsValue) -> Result<(), JsValue> {
            for candidate in parse_lookup_nodes(nodes)? {
                self.add_candidate(candidate);
            }
            Ok(())
        }

        /// Run the complete shared Saorsa walk through a WebRtcDirect batch callback.
        #[wasm_bindgen(js_name = run)]
        pub async fn run(&mut self, query_batch: Function) -> Result<String, JsValue> {
            let mut query = BrowserLookupQuery {
                callback: query_batch,
                known_endpoints: &mut self.known_endpoints,
            };
            run_iterative_lookup(
                &mut self.lookup,
                &mut query,
                gloo_timers::future::TimeoutFuture::new(
                    ant_protocol::transport::LOOKUP_TIMEOUT_SECS * 1_000,
                ),
            )
            .await
            .map(|termination| format!("{termination:?}"))
            .map_err(|error| JsValue::from_str(&error.to_string()))
        }

        /// Successful responders in final closest-first order.
        #[wasm_bindgen(js_name = results)]
        pub fn results(&self) -> Result<JsValue, JsValue> {
            let nodes = self
                .lookup
                .results()
                .into_iter()
                .map(|candidate| candidate.wire)
                .collect::<Vec<_>>();
            serde_wasm_bindgen::to_value(&nodes)
                .map_err(|error| JsValue::from_str(&error.to_string()))
        }

        /// Peer IDs selected for network queries, in query order.
        #[wasm_bindgen(js_name = queriedPeers)]
        pub fn queried_peers(&self) -> Result<JsValue, JsValue> {
            let peers = self
                .lookup
                .queried_peers()
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>();
            serde_wasm_bindgen::to_value(&peers)
                .map_err(|error| JsValue::from_str(&error.to_string()))
        }
    }

    impl BrowserIterativeLookup {
        fn add_candidate(&mut self, candidate: BrowserLookupCandidate) {
            if let Some(candidate) =
                resolve_candidate_endpoint(&mut self.known_endpoints, candidate)
            {
                let _ = self.lookup.add_candidate(candidate);
            }
        }
    }

    struct BrowserLookupQuery<'a> {
        callback: Function,
        known_endpoints: &'a mut HashMap<LookupKey, BrowserLookupEndpoint>,
    }

    impl LookupQuery<BrowserLookupCandidate> for BrowserLookupQuery<'_> {
        type Error = String;

        async fn query_batch(
            &mut self,
            target: LookupKey,
            count: usize,
            iteration: usize,
            batch: Vec<BrowserLookupCandidate>,
        ) -> Result<Vec<LookupQueryOutcome<BrowserLookupCandidate>>, Self::Error> {
            let request = BrowserLookupBatch {
                target: hex::encode(target),
                count,
                iteration,
                candidates: batch.into_iter().map(|candidate| candidate.wire).collect(),
            };
            let request = serde_wasm_bindgen::to_value(&request)
                .map_err(|error| format!("could not encode lookup batch: {error}"))?;
            let returned = self
                .callback
                .call1(&JsValue::NULL, &request)
                .map_err(js_error_message)?;
            let returned = JsFuture::from(Promise::resolve(&returned))
                .await
                .map_err(js_error_message)?;
            let outcomes: Vec<BrowserLookupQueryOutcome> = serde_wasm_bindgen::from_value(returned)
                .map_err(|error| format!("invalid lookup batch response: {error}"))?;

            outcomes
                .into_iter()
                .map(|outcome| match outcome {
                    BrowserLookupQueryOutcome::Succeeded {
                        responder,
                        candidates,
                    } => {
                        let responder = parse_lookup_key(&responder, "lookup responder")
                            .map_err(js_error_message)?;
                        let candidates = candidates
                            .into_iter()
                            .map(BrowserLookupCandidate::parse)
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(js_error_message)?
                            .into_iter()
                            .filter_map(|candidate| {
                                resolve_candidate_endpoint(self.known_endpoints, candidate)
                            })
                            .collect();
                        Ok(LookupQueryOutcome::Succeeded {
                            responder,
                            candidates,
                        })
                    }
                    BrowserLookupQueryOutcome::Failed { responder } => {
                        parse_lookup_key(&responder, "lookup responder")
                            .map(|responder| LookupQueryOutcome::Failed { responder })
                            .map_err(js_error_message)
                    }
                    BrowserLookupQueryOutcome::Unresponsive { responder } => {
                        parse_lookup_key(&responder, "lookup responder")
                            .map(|responder| LookupQueryOutcome::Unresponsive { responder })
                            .map_err(js_error_message)
                    }
                })
                .collect()
        }
    }

    fn resolve_candidate_endpoint(
        known_endpoints: &mut HashMap<LookupKey, BrowserLookupEndpoint>,
        mut candidate: BrowserLookupCandidate,
    ) -> Option<BrowserLookupCandidate> {
        if let Some(endpoint) = candidate.wire.webrtc_direct.clone() {
            known_endpoints.insert(candidate.peer_id, endpoint);
        } else if let Some(endpoint) = known_endpoints.get(&candidate.peer_id) {
            candidate.wire.webrtc_direct = Some(endpoint.clone());
        }
        candidate.wire.webrtc_direct.as_ref()?;
        Some(candidate)
    }

    fn js_error_message(value: JsValue) -> String {
        value
            .as_string()
            .unwrap_or_else(|| format!("JavaScript lookup callback failed: {value:?}"))
    }

    fn parse_lookup_nodes(value: JsValue) -> Result<Vec<BrowserLookupCandidate>, JsValue> {
        let nodes: Vec<BrowserLookupNode> = serde_wasm_bindgen::from_value(value)
            .map_err(|error| JsValue::from_str(&format!("invalid lookup nodes: {error}")))?;
        nodes
            .into_iter()
            .map(BrowserLookupCandidate::parse)
            .collect()
    }

    fn parse_lookup_key(value: &str, label: &str) -> Result<LookupKey, JsValue> {
        let value = value.strip_prefix("0x").unwrap_or(value);
        let bytes = hex::decode(value)
            .map_err(|error| JsValue::from_str(&format!("invalid {label}: {error}")))?;
        bytes.try_into().map_err(|bytes: Vec<u8>| {
            JsValue::from_str(&format!(
                "invalid {label}: expected 32 bytes, received {}",
                bytes.len()
            ))
        })
    }

    /// Install a readable panic hook for browser developer tools.
    #[wasm_bindgen(start)]
    pub fn start() {
        console_error_panic_hook::set_once();
    }

    /// Validate and normalize a WebRTC Direct multiaddress in shared Rust.
    #[wasm_bindgen(js_name = parseWebRtcDirectMultiaddr)]
    pub fn parse_webrtc_direct_multiaddr_wasm(endpoint: JsValue) -> Result<JsValue, JsValue> {
        let input: BrowserEndpointInput = serde_wasm_bindgen::from_value(endpoint)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let parsed = parse_webrtc_direct_multiaddr(input.multiaddr())
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&parsed).map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Decode and bound-check a complete WebRTC browser response frame.
    #[wasm_bindgen(js_name = parseResponseFrame)]
    pub fn parse_response_frame_wasm(frame: &[u8]) -> Result<JsValue, JsValue> {
        let parsed =
            parse_response_frame(frame).map_err(|error| JsValue::from_str(&error.to_string()))?;
        parsed
            .serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true))
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Build the ICE-lite answer pinned by a WebRTC Direct endpoint.
    #[wasm_bindgen(js_name = serverAnswerFromEndpoint)]
    pub fn server_answer_from_endpoint_wasm(
        endpoint: JsValue,
        ice_credential: &str,
    ) -> Result<JsValue, JsValue> {
        let input: BrowserEndpointInput = serde_wasm_bindgen::from_value(endpoint)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let endpoint = parse_webrtc_direct_multiaddr(input.multiaddr())
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let sdp = server_answer_sdp(&endpoint, ice_credential)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&BrowserSessionDescription {
            description_type: "answer",
            sdp,
        })
        .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Derive the v2 server ufrag from an unchanged browser local description.
    #[wasm_bindgen(js_name = webRtcDirectV2ServerCredential)]
    pub fn web_rtc_direct_v2_server_credential_wasm(local_sdp: &str) -> Result<String, JsValue> {
        let password = ice_password_from_sdp(local_sdp)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        v2_server_ice_credential(&password).map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Read bundled mainnet WebRTC seeds and evmlib payment defaults without I/O.
    #[wasm_bindgen(js_name = mainnetNetworkDefaults)]
    pub fn mainnet_network_defaults_wasm() -> Result<JsValue, JsValue> {
        let defaults = crate::network_defaults::browser_mainnet_defaults()
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&defaults)
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Decode a `darwin://manifest/...` link, a `darwin://<address>` file
    /// link or a bare address (ADR-0006); upstream's `ant://` links are read
    /// too. A manifest comes back with its entries, embedded DataMaps
    /// included as bytes ready for `downloadPrivateFile`; a file link comes
    /// back as `{ kind: "file", address }`.
    #[wasm_bindgen(js_name = parseManifestLink)]
    pub fn parse_manifest_link_wasm(link: &str) -> Result<JsValue, JsValue> {
        let parsed = crate::data::manifest::parse_link(link)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let view = match parsed {
            crate::data::manifest::Link::File(address) => BrowserLinkView::File {
                address: hex::encode(address),
            },
            crate::data::manifest::Link::Manifest(manifest) => BrowserLinkView::Manifest {
                manifest: BrowserManifestView::from_manifest(&manifest)
                    .map_err(|error| JsValue::from_str(&error.to_string()))?,
            },
        };
        serde_wasm_bindgen::to_value(&view).map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Decode the bytes of a manifest file, `.darwin` or upstream's `.ant`
    /// (ADR-0006).
    #[wasm_bindgen(js_name = decodeManifest)]
    pub fn decode_manifest_wasm(bytes: &[u8]) -> Result<JsValue, JsValue> {
        let manifest = crate::data::manifest::Manifest::decode(bytes)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let view = BrowserManifestView::from_manifest(&manifest)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&view).map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Build canonical `.darwin` bytes and a compact `darwin://` share link
    /// without network I/O.
    #[wasm_bindgen(js_name = createManifest)]
    pub fn create_manifest_wasm(input: JsValue) -> Result<JsValue, JsValue> {
        reject_unknown_keys(&input, struct_fields::<ManifestInput>())
            .map_err(|e| JsValue::from_str(&e))?;
        if input.is_object() {
            let torrent = js_sys::Reflect::get(&input, &JsValue::from_str(TORRENT_FIELD))?;
            reject_unknown_keys(&torrent, struct_fields::<TorrentInput>())
                .map_err(|e| JsValue::from_str(&e))?;
        }
        let input: ManifestInput = serde_wasm_bindgen::from_value(input)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let result = input
            .create()
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&result).map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Format a public file link using the shared link grammar: `darwin://`
    /// and the address, from a bare address or a `darwin://` or `ant://` link.
    #[wasm_bindgen(js_name = createFileLink)]
    pub fn create_file_link_wasm(address: &str) -> Result<String, JsValue> {
        match crate::data::manifest::parse_link(address)
            .map_err(|error| JsValue::from_str(&error.to_string()))?
        {
            crate::data::manifest::Link::File(address) => {
                Ok(crate::data::manifest::file_link(&address))
            }
            _ => Err(JsValue::from_str("expected a public file address")),
        }
    }

    /// Validate and normalize browser bootstrap and public-file metadata.
    #[wasm_bindgen(js_name = parseBrowserManifest)]
    pub fn parse_browser_manifest_wasm(value: JsValue) -> Result<JsValue, JsValue> {
        let value: serde_json::Value = serde_wasm_bindgen::from_value(value)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let manifest =
            parse_browser_manifest(value).map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&manifest)
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Compute the native EVM `PaymentQuote` hash.
    #[wasm_bindgen(js_name = paymentQuoteHash)]
    #[must_use]
    pub fn payment_quote_hash_wasm(
        signed_bytes: &[u8],
        public_key: &[u8],
        signature: &[u8],
    ) -> String {
        hex::encode(payment_quote_hash(signed_bytes, public_key, signature))
    }

    /// Fully verify a storage quote before exposing it to a wallet signer.
    ///
    /// Its price must lie in the band its committed key count allows. Its
    /// `amount` is a full chunk's, three times its price, unless
    /// `chunk_length` is given: then it is the weighted amount for a chunk
    /// of that many bytes, by its size class. Pass `chunk_length` only for a
    /// quote obtained by a `quote_chunk` at the next browser protocol version
    /// (`BROWSER_QUOTE_PROTOCOL_VERSION`), sent only to a node that advertises
    /// `size_priced_quote` in hello: a node that doesn't closes the channel on
    /// such a frame (the core reports that as `unsupported_version`, with no
    /// quote, and the node is skipped), and a node quoting a `quote_chunk` at
    /// the current version expects the full amount, which every node accepts.
    /// (This core's own
    /// quotes are `chunk_protocol` requests declaring settlement version 2,
    /// which every node parses at the current version.)
    #[wasm_bindgen(js_name = verifyStorageQuote)]
    pub fn verify_storage_quote_wasm(
        quote: JsValue,
        expected_address: &str,
        expected_peer_id: &str,
        chunk_length: Option<u32>,
    ) -> Result<JsValue, JsValue> {
        let quote: BrowserQuoteArtifact = serde_wasm_bindgen::from_value(quote)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let weight = chunk_length.map_or(
            ant_protocol::payment::pricing::RecordWeight::FULL,
            |length| {
                ant_protocol::payment::pricing::record_weight(
                    ant_protocol::DATA_TYPE_CHUNK,
                    length as usize,
                )
            },
        );
        let verified = verify_storage_quote(quote, expected_address, expected_peer_id, weight)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&verified)
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Decode a confirmed vault event using the native ABI and prepared request.
    #[wasm_bindgen(js_name = decodeMerklePaymentReceipt)]
    pub fn decode_merkle_payment_receipt(
        request: JsValue,
        vault: &str,
        logs: JsValue,
    ) -> Result<JsValue, JsValue> {
        let request = serde_wasm_bindgen::from_value(request)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let logs: Vec<super::payment::PaymentLog> =
            serde_wasm_bindgen::from_value(logs).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let result = super::payment::decode_merkle_receipt(&request, vault, &logs)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_wasm_bindgen::to_value(&result).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Native `self_encryption` plus public DataMap generation.
    #[wasm_bindgen(js_name = encryptPublicFile)]
    pub fn encrypt_public_file_wasm(content: &[u8]) -> Result<JsValue, JsValue> {
        let encrypted =
            encrypt_public_file(content).map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&encrypted)
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Incremental self-encryptor used from a worker with a synchronous file reader.
    ///
    /// Each call to `nextRecord` materializes at most one encrypted record. This
    /// lets JavaScript persist the record before asking WASM for the next one,
    /// keeping plaintext and ciphertext file-sized buffers out of the page.
    #[wasm_bindgen(js_name = BrowserFileEncryptor)]
    pub struct BrowserFileEncryptor {
        stream: self_encryption::EncryptionStream<Box<dyn Iterator<Item = Bytes>>>,
        file_size: u64,
        bytes_read: Rc<Cell<u64>>,
        read_error: Rc<RefCell<Option<String>>>,
        whole_file_hasher: Rc<RefCell<blake3::Hasher>>,
        data_map_records: HashMap<[u8; 32], Bytes>,
        records: Vec<BrowserRecordInfo>,
        data_map_record_yielded: bool,
    }

    #[wasm_bindgen(js_class = BrowserFileEncryptor)]
    impl BrowserFileEncryptor {
        /// Create an encryptor around a synchronous `(offset, length) => Uint8Array` reader.
        ///
        /// Browsers expose synchronous `File` reads only inside dedicated workers,
        /// so page code should construct this class there rather than on the UI thread.
        ///
        /// `file_size` is a JavaScript number, refused unless it is a nonnegative
        /// safe integer. The file is read and encrypted at that exact size, 4 GiB
        /// and more included. The encryptor holds a few chunks of the file at a
        /// time and a short description of each chunk, not the whole file.
        /// `uploadStagedPublicFile` refuses a file of more than
        /// [`MAX_BROWSER_FILE_BYTES`] bytes, so a page that encrypts a file for
        /// a public upload checks its size first.
        #[wasm_bindgen(constructor)]
        pub fn new(file_size: f64, read_chunk: Function) -> Result<Self, JsValue> {
            let file_size =
                safe_integer(file_size, "file size").map_err(|error| JsValue::from_str(&error))?;
            if file_size < self_encryption::MIN_ENCRYPTABLE_BYTES as u64 {
                return Err(JsValue::from_str(&format!(
                    "self-encryption requires at least {} bytes",
                    self_encryption::MIN_ENCRYPTABLE_BYTES
                )));
            }

            let bytes_read = Rc::new(Cell::new(0u64));
            let iterator_bytes_read = Rc::clone(&bytes_read);
            let read_error = Rc::new(RefCell::new(None));
            let iterator_error = Rc::clone(&read_error);
            let whole_file_hasher = Rc::new(RefCell::new(blake3::Hasher::new()));
            let iterator_hasher = Rc::clone(&whole_file_hasher);
            let iterator = std::iter::from_fn(move || {
                if iterator_error.borrow().is_some() {
                    return None;
                }
                let offset = iterator_bytes_read.get();
                if offset >= file_size {
                    return None;
                }
                // The rest of the file, at most one chunk.
                let rest = usize::try_from(file_size - offset).unwrap_or(usize::MAX);
                let length = rest.min(self_encryption::MAX_CHUNK_SIZE);
                let returned = match read_chunk.call2(
                    &JsValue::NULL,
                    &JsValue::from_f64(offset as f64),
                    &JsValue::from_f64(length as f64),
                ) {
                    Ok(returned) => returned,
                    Err(error) => {
                        *iterator_error.borrow_mut() = Some(js_error_message(error));
                        return None;
                    }
                };
                if !returned.is_instance_of::<Uint8Array>() {
                    *iterator_error.borrow_mut() = Some(format!(
                        "file reader returned a non-Uint8Array at byte offset {offset}"
                    ));
                    return None;
                }
                let returned = Uint8Array::new(&returned);
                let actual = returned.length() as usize;
                if actual != length {
                    *iterator_error.borrow_mut() = Some(format!(
                        "file reader returned {actual} bytes at offset {offset}, expected {length}"
                    ));
                    return None;
                }
                let mut content = vec![0u8; actual];
                returned.copy_to(&mut content);
                iterator_hasher.borrow_mut().update(&content);
                iterator_bytes_read.set(offset + actual as u64);
                Some(Bytes::from(content))
            });
            let stream = self_encryption::stream_encrypt_u64(
                file_size,
                Box::new(iterator) as Box<dyn Iterator<Item = Bytes>>,
            )
            .map_err(|error| JsValue::from_str(&error.to_string()))?;

            Ok(Self {
                stream,
                file_size,
                bytes_read,
                read_error,
                whole_file_hasher,
                data_map_records: HashMap::new(),
                records: Vec::new(),
                data_map_record_yielded: false,
            })
        }

        /// Produce the next encrypted record, or `undefined` once all records are staged.
        ///
        /// The last record is the public data-map record: its content is the
        /// published data map as `encode_data_map` writes it, and storing it
        /// lets anyone with its address read the file. A private upload keeps
        /// that content as its data map (see `saltedHash`) and does not send
        /// the record.
        #[wasm_bindgen(js_name = nextRecord)]
        pub fn next_record(&mut self) -> Result<JsValue, JsValue> {
            if self.data_map_record_yielded {
                return Ok(JsValue::UNDEFINED);
            }

            let next = self.stream.chunks().next();
            if let Some(error) = self.read_error.borrow().as_ref() {
                return Err(JsValue::from_str(error));
            }
            if let Some(result) = next {
                let (hash, content) = result.map_err(|error| {
                    JsValue::from_str(&format!("self-encryption failed: {error}"))
                })?;
                // Once `datamap()` becomes available, stream output consists only
                // of the small encrypted child DataMaps needed to resolve the root.
                if self.stream.datamap().is_some() {
                    self.data_map_records.insert(hash.0, content.clone());
                }
                return self.serialize_record(content_address(&content), content.to_vec());
            }

            let published_data_map = self.stream.datamap().ok_or_else(|| {
                JsValue::from_str("self-encryption ended before producing a DataMap")
            })?;
            let (address, encoded) =
                crate::client_engine::files::public_map_record(published_data_map)
                    .map_err(|error| JsValue::from_str(&error))?;
            let address = hex::encode(address);
            self.data_map_record_yielded = true;
            self.serialize_record(address, encoded.to_vec())
        }

        /// Return upload metadata after `nextRecord` has reached `undefined`.
        pub fn finish(&self, name: &str, content_type: &str) -> Result<JsValue, JsValue> {
            if !self.data_map_record_yielded {
                return Err(JsValue::from_str(
                    "all encrypted records must be staged before finishing",
                ));
            }
            if self.bytes_read.get() != self.file_size {
                return Err(JsValue::from_str(&format!(
                    "file reader supplied {} bytes, expected {}",
                    self.bytes_read.get(),
                    self.file_size
                )));
            }
            let published_data_map = self
                .stream
                .datamap()
                .ok_or_else(|| JsValue::from_str("self-encryption did not produce a DataMap"))?;
            let mut get_local_chunk = |address: self_encryption::XorName| {
                self.data_map_records
                    .get(&address.0)
                    .cloned()
                    .ok_or_else(|| {
                        self_encryption::Error::Generic(format!(
                            "streaming output omitted DataMap chunk {}",
                            hex::encode(address.0)
                        ))
                    })
            };
            let root_data_map = self_encryption::get_root_data_map(
                published_data_map.clone(),
                &mut get_local_chunk,
            )
            .map_err(|error| JsValue::from_str(&format!("self-encryption failed: {error}")))?;
            let public_record = self.records.last().ok_or_else(|| {
                JsValue::from_str("self-encryption omitted the public DataMap record")
            })?;
            let staged = BrowserStagedFile {
                name: name.to_string(),
                content_type: if content_type.is_empty() {
                    "application/octet-stream".to_string()
                } else {
                    content_type.to_string()
                },
                address: public_record.address.clone(),
                blake3: self
                    .whole_file_hasher
                    .borrow()
                    .clone()
                    .finalize()
                    .to_hex()
                    .to_string(),
                size: self.file_size,
                data_map_size: public_record.size,
                chunks: chunk_infos(&root_data_map),
                records: self.records.clone(),
            };
            serde_wasm_bindgen::to_value(&staged)
                .map_err(|error| JsValue::from_str(&error.to_string()))
        }
    }

    impl BrowserFileEncryptor {
        fn serialize_record(
            &mut self,
            address: String,
            content: Vec<u8>,
        ) -> Result<JsValue, JsValue> {
            self.records.push(BrowserRecordInfo {
                address: address.clone(),
                size: content.len(),
            });
            serde_wasm_bindgen::to_value(&BrowserRecord { address, content })
                .map_err(|error| JsValue::from_str(&error.to_string()))
        }
    }

    /// Native BLAKE3 content address.
    #[wasm_bindgen(js_name = contentAddress)]
    #[must_use]
    pub fn content_address_wasm(content: &[u8]) -> String {
        content_address(content)
    }

    /// Verify one content-addressed record with native BLAKE3.
    #[wasm_bindgen(js_name = verifyRecord)]
    pub fn verify_record_wasm(address: &str, content: &[u8]) -> Result<String, JsValue> {
        verify_record(address, content).map_err(|error| JsValue::from_str(&error.to_string()))?;
        Ok(content_address(content))
    }

    /// Decode a native public DataMap (plain, or in an envelope) for
    /// browser-side record retrieval.
    #[wasm_bindgen(js_name = decodePublicDataMap)]
    pub fn decode_public_data_map_wasm(content: &[u8]) -> Result<JsValue, JsValue> {
        let chunks = super::decode_public_data_map(content)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&chunks).map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Native public DataMap decoding (plain, or in an envelope) and
    /// whole-file reconstruction.
    #[wasm_bindgen(js_name = decryptPublicFile)]
    pub fn decrypt_public_file_wasm(
        data_map_content: &[u8],
        encrypted_contents: Array,
    ) -> Result<Uint8Array, JsValue> {
        let encrypted_contents = encrypted_contents
            .iter()
            .map(|value| Uint8Array::new(&value).to_vec())
            .collect::<Vec<_>>();
        let plaintext = decrypt_public_file(data_map_content, &encrypted_contents)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        Ok(Uint8Array::from(plaintext.as_slice()))
    }

    /// The salted hash a private file's envelope holds, as 64 lowercase hex
    /// characters: BLAKE3 of the 32-byte `salt` followed by `dataMap`, the
    /// data map's canonical bytes (anything else is refused). For a file
    /// from `BrowserFileEncryptor`, `dataMap` is the content of its last
    /// record, the public data-map record (`encode_data_map` of the published
    /// data map): a private upload keeps those bytes as its data map and does
    /// not send that record.
    #[wasm_bindgen(js_name = saltedHash)]
    pub fn salted_hash_wasm(salt: &[u8], data_map: &[u8]) -> Result<String, JsValue> {
        super::salted_hash(salt, data_map)
            .map(hex::encode)
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Add a private file's data map and 32-byte salt to its envelope's
    /// payment record (hex text, as an upload's `.record` holds it) and
    /// return the revealed record as hex text. `dataMap` is the bytes
    /// `saltedHash` was given: for a file from `BrowserFileEncryptor`, the
    /// content of its last record, which a private upload keeps and does not
    /// send. Refused when they do not match the envelope's salted hash. The
    /// revealed record opens the file.
    #[wasm_bindgen(js_name = revealRecord)]
    pub fn reveal_record_wasm(
        record: &str,
        data_map: &[u8],
        salt: &[u8],
    ) -> Result<String, JsValue> {
        super::reveal_record(record, data_map, salt)
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// The records body of `pieces`, in order, as one `Uint8Array`: for
    /// each piece, its length as 4 big-endian bytes, then its bytes. To send
    /// a private file encrypted with `BrowserFileEncryptor`, a page gives
    /// the contents of its records before the last one, a few at a time,
    /// and appends each result to the body in order. The last record, the
    /// public data-map record, is not given: it is refused, as are an empty
    /// piece and a piece of more than 4194304 bytes (MAX_CHUNK_SIZE). The
    /// pieces are treated one at a time, in order, and the error names the
    /// first piece refused, by its number in `pieces`, from 1; no bytes are
    /// returned. An empty array gives an empty `Uint8Array`.
    #[wasm_bindgen(js_name = recordsPart)]
    pub fn records_part_wasm(pieces: Vec<Uint8Array>) -> Result<Uint8Array, JsValue> {
        let to_js = |error: super::BrowserError| JsValue::from_str(&error.to_string());
        // The length of each piece is checked just before that piece is
        // copied into WASM memory, so a piece refused for its length is never
        // copied. That refusal ends the pieces the writer gets and is held in
        // `refused`; the writer has accepted every piece before it. When the
        // writer refuses an earlier piece, no later piece is looked at. The
        // iterator is fused, so after that refusal it gives nothing more,
        // however it is read.
        let mut refused = None;
        let copied = pieces
            .iter()
            .enumerate()
            .map_while(|(index, piece)| {
                let length = piece.length() as usize;
                match crate::data::client::records_body::check_length(index + 1, length) {
                    Ok(()) => Some(piece.to_vec()),
                    Err(error) => {
                        refused = Some(error);
                        None
                    }
                }
            })
            .fuse();
        let written = super::records_part(copied);
        if let Some(error) = refused {
            return Err(to_js(super::records_error(error)));
        }
        let body = written.map_err(to_js)?;
        Ok(Uint8Array::from(body.as_slice()))
    }

    /// The canonical data-map bytes an envelope's payment record (hex text)
    /// gives, for `downloadPrivateFile`: the envelope's own data map, or the
    /// revealed one of a private file. A private file's record that is not
    /// revealed gives none, and the error says so. The payment is not checked.
    #[wasm_bindgen(js_name = recordDataMap)]
    pub fn record_data_map_wasm(record: &str) -> Result<Uint8Array, JsValue> {
        let data_map = super::record_data_map(record)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        Ok(Uint8Array::from(data_map.as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        "browser whole-file fixture\n".repeat(160).into_bytes()
    }

    #[test]
    fn public_data_map_decoders_unwrap_envelopes() {
        let content = fixture();
        let (map, encrypted) =
            self_encryption::encrypt(Bytes::from(content.clone())).expect("encrypt fixture");
        let records: Vec<Vec<u8>> = encrypted
            .iter()
            .map(|chunk| chunk.content.to_vec())
            .collect();
        let plain = rmp_serde::to_vec(&map).expect("encode the data map");
        let infos = decode_public_data_map(&plain).expect("a plain data map");
        // A readable version 2 envelope, as an unlisted or listed upload
        // stores it at the file's address.
        let metadata = ant_listings::Metadata {
            content_type: Some("text/plain".into()),
            name: Some("notes.txt".into()),
        };
        let readable = ant_listings::Envelope::readable(
            &map,
            metadata.clone(),
            ant_listings::ShownFields::ALL,
            true,
        )
        .expect("envelope")
        .to_bytes();
        assert_eq!(decode_public_data_map(&readable).expect("readable"), infos);
        assert_eq!(
            decrypt_public_file(&readable, &records).expect("decrypt"),
            content
        );
        // A private file's envelope withholds its data map, and says so.
        let withheld = ant_listings::Envelope::withheld(
            &map,
            &[3; 32],
            metadata,
            ant_listings::ShownFields::ALL,
            false,
        )
        .expect("envelope")
        .to_bytes();
        for error in [
            decode_public_data_map(&withheld).unwrap_err(),
            decrypt_public_file(&withheld, &records).unwrap_err(),
        ] {
            assert!(
                matches!(&error, BrowserError::DataMap(message)
                    if message == crate::client_engine::files::WITHHELD_MESSAGE),
                "{error}"
            );
        }
        // Neither a data map nor an envelope.
        assert!(matches!(
            decode_public_data_map(b"not a data map"),
            Err(BrowserError::DataMap(_))
        ));
    }

    #[test]
    fn native_browser_encrypt_matches_existing_wire_vector() {
        let encrypted = encrypt_public_file(&fixture()).expect("encrypt fixture");
        assert_eq!(
            encrypted
                .chunks
                .iter()
                .map(|chunk| chunk.dst_hash.as_str())
                .collect::<Vec<_>>(),
            vec![
                "c024c6884a2f39be7ba07c3d9636efedeb94df7397fcd38bac5ae904643c5cc9",
                "350a88e6eb0b2a3e774107a212a272b4191af69ca4366a4b91f5a1e5872c459a",
                "d73db5a8b0be3b571b40d2b80ff490fe45e135f1992c5863ecb78e25d00ceddb",
            ]
        );
        assert_eq!(
            encrypted.address,
            "0d3636dd504d04a236f7e104909234766f077fa7e1ca4a18293d3d168d5f169b"
        );
        assert_eq!(
            encrypted.blake3,
            "e0e422267ac59c56bf032d6d830035d343369d20147dd5f6b63351a29b015f22"
        );
    }

    #[test]
    fn native_browser_round_trip_and_tamper_rejection() {
        let content = fixture();
        let encrypted = encrypt_public_file(&content).expect("encrypt fixture");
        let data_map = &encrypted.records.last().expect("DataMap record").content;
        let chunks = encrypted.records[..encrypted.records.len() - 1]
            .iter()
            .map(|record| record.content.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            decrypt_public_file(data_map, &chunks).expect("decrypt fixture"),
            content
        );

        let mut tampered = chunks;
        tampered[0][0] ^= 1;
        assert!(decrypt_public_file(data_map, &tampered).is_err());
    }

    #[test]
    fn nested_data_map_round_trip() {
        let size = 3 * self_encryption::MAX_CHUNK_SIZE + 1;
        let content = (0..size).map(|index| index as u8).collect::<Vec<_>>();
        let encrypted = encrypt_public_file(&content).expect("encrypt nested fixture");
        assert_eq!(encrypted.chunks.len(), 4);
        assert!(encrypted.records.len() > encrypted.chunks.len() + 1);

        let data_map = &encrypted.records.last().expect("DataMap record").content;
        let published: DataMap = rmp_serde::from_slice(data_map).expect("decode published map");
        assert!(published.is_child());

        let mut required_addresses = decode_public_data_map(data_map)
            .expect("decode child map")
            .into_iter()
            .map(|chunk| chunk.dst_hash)
            .collect::<HashSet<_>>();
        required_addresses.extend(encrypted.chunks.iter().map(|chunk| chunk.dst_hash.clone()));
        let records = encrypted.records[..encrypted.records.len() - 1]
            .iter()
            .filter(|record| required_addresses.contains(&record.address))
            .map(|record| record.content.clone())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), encrypted.records.len() - 1);
        assert_eq!(
            decrypt_public_file(data_map, &records).expect("decrypt nested fixture"),
            content
        );
    }

    const SALT: [u8; 32] = [3; 32];

    /// The data map self-encryption streams out for `content` read in pieces
    /// of `piece` bytes.
    fn streamed_map(content: &[u8], piece: usize) -> DataMap {
        let pieces = content
            .chunks(piece)
            .map(Bytes::copy_from_slice)
            .collect::<Vec<_>>();
        let mut stream = self_encryption::stream_encrypt(content.len(), pieces.into_iter())
            .expect("stream encryption");
        for chunk in stream.chunks() {
            chunk.expect("encrypted chunk");
        }
        stream.into_datamap().expect("data map")
    }

    /// A private envelope's payment record before its reveal. Revealing it
    /// and reading its data map never read the quote.
    fn unrevealed_record(data_map: &DataMap) -> ant_listings::EnvelopeProof {
        let envelope = crate::data::EnvelopeOptions::private()
            .envelope(data_map, Some(&SALT))
            .expect("envelope");
        ant_listings::EnvelopeProof {
            address: envelope.address(),
            envelope: envelope.to_bytes(),
            tx_hash: [0x5a; 32],
            quote: vec![0xc0],
            data_map: None,
            salt: None,
        }
    }

    #[test]
    fn salted_hash_is_the_listings_salted_hash_of_a_data_map() {
        let encrypted = encrypt_public_file(&fixture()).expect("encrypt fixture");
        let data_map = &encrypted.records.last().expect("data-map record").content;
        assert_eq!(
            salted_hash(&SALT, data_map).expect("salted hash"),
            ant_listings::salted_hash(&SALT, data_map)
        );
        // A salt that is not 32 bytes is refused, and so are bytes that are
        // not a data map's canonical encoding: an encrypted piece, or a data
        // map with a byte after it.
        assert!(matches!(
            salted_hash(&SALT[..31], data_map),
            Err(BrowserError::Invalid(_))
        ));
        assert!(matches!(
            salted_hash(&SALT, &encrypted.records[0].content),
            Err(BrowserError::DataMap(_))
        ));
        let mut trailing = data_map.clone();
        trailing.push(0);
        assert!(matches!(
            salted_hash(&SALT, &trailing),
            Err(BrowserError::DataMap(_))
        ));
    }

    /// The encryptor's last record, the public data-map record, holds the
    /// data map's bytes as `encode_data_map` writes them, so its salted hash
    /// is the one a native private upload of the same file and salt puts in
    /// its envelope: for a small file and for one whose data map is shrunk
    /// into child maps.
    #[test]
    fn the_last_records_salted_hash_is_a_native_private_envelopes() {
        let nested = (0..3 * self_encryption::MAX_CHUNK_SIZE + 1)
            .map(|index| index as u8)
            .collect::<Vec<_>>();
        for content in [fixture(), nested] {
            // As `BrowserFileEncryptor` streams the file: pieces of
            // MAX_CHUNK_SIZE, then the public data-map record.
            let browser_map = streamed_map(&content, self_encryption::MAX_CHUNK_SIZE);
            let (_, last) = crate::client_engine::files::public_map_record(&browser_map)
                .expect("data-map record");
            // As a native upload encrypts the file, 8 KiB at a time.
            let native_map = streamed_map(&content, 8192);
            assert_eq!(
                &last[..],
                ant_listings::encode_data_map(&native_map)
                    .expect("encode")
                    .as_slice()
            );
            let envelope = crate::data::EnvelopeOptions::private()
                .envelope(&native_map, Some(&SALT))
                .expect("envelope");
            assert_eq!(
                Some(&salted_hash(&SALT, &last).expect("salted hash")),
                envelope.salted_hash()
            );
            // `encryptPublicFile` ends with the same record.
            let encrypted = encrypt_public_file(&content).expect("encrypt");
            assert_eq!(
                encrypted.records.last().expect("data-map record").content,
                last.to_vec()
            );
        }
    }

    #[test]
    fn a_revealed_record_gives_its_data_map_and_an_unrevealed_one_none() {
        let encrypted = encrypt_public_file(&fixture()).expect("encrypt fixture");
        let data_map = encrypted
            .records
            .last()
            .expect("data-map record")
            .content
            .clone();
        let map: DataMap = rmp_serde::from_slice(&data_map).expect("data map");
        let record = unrevealed_record(&map);
        let text = record.to_hex().expect("hex");

        let unrevealed = record_data_map(&text).unwrap_err();
        assert!(
            matches!(&unrevealed, BrowserError::Record(message)
                if message.contains("doesn't reveal its data map")),
            "{unrevealed}"
        );

        let revealed = reveal_record(&text, &data_map, &SALT).expect("reveal");
        let parsed = ant_listings::EnvelopeProof::from_hex(&revealed).expect("revealed record");
        assert_eq!(parsed.data_map.as_deref(), Some(data_map.as_slice()));
        assert_eq!(parsed.salt, Some(SALT));
        assert_eq!(
            ant_listings::EnvelopeProof {
                data_map: None,
                salt: None,
                ..parsed
            },
            record
        );
        assert_eq!(record_data_map(&revealed).expect("data map"), data_map);

        // A wrong salt, a salt that is not 32 bytes, and text that is not a
        // record are refused.
        assert!(matches!(
            reveal_record(&text, &data_map, &[4; 32]),
            Err(BrowserError::Record(_))
        ));
        assert!(matches!(
            reveal_record(&text, &data_map, &SALT[..16]),
            Err(BrowserError::Invalid(_))
        ));
        assert!(matches!(
            reveal_record("not a record", &data_map, &SALT),
            Err(BrowserError::Record(_))
        ));

        // A readable envelope's record gives the data map it carries.
        let readable = crate::data::EnvelopeOptions::unlisted()
            .envelope(&map, None)
            .expect("envelope");
        let readable = ant_listings::EnvelopeProof {
            address: readable.address(),
            envelope: readable.to_bytes(),
            ..record
        };
        assert_eq!(
            record_data_map(&readable.to_hex().expect("hex")).expect("data map"),
            data_map
        );
    }

    #[test]
    fn records_part_is_the_records_body_writers_bytes() {
        let encrypted = encrypt_public_file(&fixture()).expect("encrypt fixture");
        let (data_map, pieces) = encrypted.records.split_last().expect("records");
        let pieces = pieces
            .iter()
            .map(|record| record.content.as_slice())
            .collect::<Vec<_>>();
        let mut body = Vec::new();
        crate::data::write_records_body(&mut body, &pieces).expect("records body");
        assert_eq!(records_part(&pieces).expect("records part"), body);

        // The last record, the public data-map record, is refused, alone and
        // after the pieces, by its number in the call.
        let after = [pieces.as_slice(), &[data_map.content.as_slice()]].concat();
        for (part, number) in [
            (vec![data_map.content.as_slice()], 1),
            (after, pieces.len() + 1),
        ] {
            let refused = records_part(&part).unwrap_err();
            assert!(
                matches!(&refused, BrowserError::Invalid(message)
                if message.starts_with(&format!(
                    "piece {number} of the records body is exactly a data map"
                ))),
                "{refused}"
            );
        }
    }

    #[test]
    fn records_part_names_the_first_piece_refused() {
        let encrypted = encrypt_public_file(&fixture()).expect("encrypt fixture");
        let (data_map, pieces) = encrypted.records.split_last().expect("records");
        let data_map = data_map.content.as_slice();
        let piece = pieces[0].content.as_slice();
        let empty: &[u8] = &[];
        // The writer treats the pieces one at a time, in order, so the error
        // names the first piece refused, whatever the pieces after it.
        let refused = records_part([data_map, empty]).unwrap_err().to_string();
        assert!(
            refused.contains("piece 1 of the records body is exactly a data map"),
            "{refused}"
        );
        let refused = records_part([piece, empty, data_map])
            .unwrap_err()
            .to_string();
        assert!(refused.contains("piece 2 is 0 bytes"), "{refused}");
    }

    /// The native half of a check that the browser build's
    /// `BrowserFileEncryptor` gives the output native encryption gives, for a
    /// file of any size. It encrypts the first `ANT_ENCRYPTOR_PROOF_SIZE`
    /// bytes of the file at `ANT_ENCRYPTOR_PROOF_FILE` with `stream_encrypt`,
    /// reading 8 KiB at a time as a native upload reads a file, and prints one
    /// line: `PROOF` and a JSON object with the size, the number of encrypted
    /// pieces, the BLAKE3 hash of their addresses in order, the data map's
    /// bytes in hex (as `encode_data_map` writes them, the bytes a private
    /// upload keeps), the time taken and the peak memory. The browser half is
    /// `wasm-tests/encryptor-proof.mjs`; the same size, pieces, addresses and
    /// data map on both lines are the same output.
    ///
    /// `ANT_ENCRYPTOR_PROOF_FILE=<file> ANT_ENCRYPTOR_PROOF_SIZE=<bytes>
    /// cargo test -p ant-core --lib -- --ignored --nocapture encryptor_proof`
    #[test]
    #[ignore = "reads the file that ANT_ENCRYPTOR_PROOF_FILE names"]
    fn encryptor_proof_native_half() {
        use std::io::Read;

        let path = std::env::var("ANT_ENCRYPTOR_PROOF_FILE").expect("ANT_ENCRYPTOR_PROOF_FILE");
        let size: u64 = std::env::var("ANT_ENCRYPTOR_PROOF_SIZE")
            .expect("ANT_ENCRYPTOR_PROOF_SIZE")
            .parse()
            .expect("ANT_ENCRYPTOR_PROOF_SIZE is a number of bytes");
        let started = std::time::Instant::now();
        let mut file = std::fs::File::open(&path)
            .expect("open the file")
            .take(size);
        let pieces = std::iter::from_fn(move || {
            let mut piece = vec![0u8; 8192];
            let read = file.read(&mut piece).expect("read the file");
            if read == 0 {
                return None;
            }
            piece.truncate(read);
            Some(Bytes::from(piece))
        });
        let size_usize = usize::try_from(size).expect("the size fits usize");
        let mut stream = self_encryption::stream_encrypt(size_usize, pieces).expect("stream");
        let mut addresses = blake3::Hasher::new();
        let mut count = 0u64;
        for piece in stream.chunks() {
            let (_, content) = piece.expect("an encrypted piece");
            addresses.update(&ant_protocol::compute_address(&content));
            count += 1;
        }
        let data_map =
            ant_listings::encode_data_map(stream.datamap().expect("data map")).expect("encode");
        let seconds = started.elapsed().as_secs_f64();
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let peak_kib: u64 = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|kib| kib.trim_end_matches("kB").trim().parse().ok())
            .unwrap_or(0);
        println!(
            "PROOF {{\"side\":\"native\",\"size\":{size},\"pieces\":{count},\"addresses\":\"{}\",\"data_map\":\"{}\",\"seconds\":{seconds:.1},\"peak_rss_kib\":{peak_kib}}}",
            addresses.finalize().to_hex(),
            hex::encode(data_map),
        );
    }
}

/// What a parsed `darwin://` (or `ant://`) link points at, shaped for
/// JavaScript.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum BrowserLinkView {
    /// A public file by DataMap address (hex).
    File {
        /// Hex address.
        address: String,
    },
    /// A manifest carried by the link.
    Manifest {
        /// The decoded manifest.
        manifest: BrowserManifestView,
    },
}

/// A manifest shaped for JavaScript: every entry carries its effective
/// name, kind and address, and embedded entries carry the DataMap bytes a
/// private download takes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserManifestView {
    /// Suggested root directory name.
    pub name: Option<String>,
    /// BitTorrent identity of the same files, hex encoded, when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub torrent: Option<BrowserTorrentView>,
    /// Entries in manifest order.
    pub entries: Vec<BrowserManifestEntryView>,
}

/// A manifest's torrent reference shaped for JavaScript.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserTorrentView {
    /// Hex SHA-1 info hash of a v1 torrent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info_hash_v1: Option<String>,
    /// Hex SHA-256 info hash of a v2 or hybrid torrent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info_hash_v2: Option<String>,
}

/// One manifest entry shaped for JavaScript.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserManifestEntryView {
    /// Effective name: the path, or the hex content address.
    pub name: String,
    /// Relative path when the entry has one.
    pub path: Option<String>,
    /// Size hint recorded by the manifest's creator; unverified.
    pub size: Option<u64>,
    /// Exact plaintext size, known when the entry embeds a root DataMap.
    pub known_size: Option<u64>,
    /// Hex SHA-256 of the plaintext recorded by the manifest's creator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `embedded` or `public`.
    pub kind: String,
    /// Hex content address.
    pub address: String,
    /// Canonical DataMap bytes for an embedded entry.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub data_map: Option<Vec<u8>>,
}

impl BrowserManifestView {
    pub fn from_manifest(
        manifest: &crate::data::manifest::Manifest,
    ) -> Result<Self, crate::data::manifest::ManifestError> {
        Self::addressed_from(manifest, manifest)
    }

    /// [`Self::from_manifest`] for a caller holding the manifest's
    /// [`link_form`](crate::data::manifest::Manifest::link_form) too. Its
    /// DataMaps are already shrunk, so addresses come from it without
    /// self-encrypting any embedded DataMap again.
    pub(crate) fn from_manifest_and_link(
        manifest: &crate::data::manifest::Manifest,
        link: &crate::data::manifest::Manifest,
    ) -> Result<Self, crate::data::manifest::ManifestError> {
        if link.entries.len() != manifest.entries.len() {
            return Err(crate::data::manifest::ManifestError::Encode(
                "link form does not match its manifest".into(),
            ));
        }
        Self::addressed_from(manifest, link)
    }

    /// The view of `manifest`, taking each entry's address from the entry
    /// at the same position in `addresses`, a manifest with the same
    /// content addresses in the same order.
    fn addressed_from(
        manifest: &crate::data::manifest::Manifest,
        addresses: &crate::data::manifest::Manifest,
    ) -> Result<Self, crate::data::manifest::ManifestError> {
        let mut entries = Vec::with_capacity(manifest.entries.len());
        for (entry, addressed) in manifest.entries.iter().zip(&addresses.entries) {
            let data_map = match &entry.source {
                crate::data::manifest::ContentRef::Embedded { data_map } => Some(
                    rmp_serde::to_vec(data_map)
                        .map_err(|e| crate::data::manifest::ManifestError::Encode(e.to_string()))?,
                ),
                crate::data::manifest::ContentRef::Public { .. } => None,
            };
            // An embedded entry's address comes from self-encrypting its
            // DataMap; derive it once for both the name and the address.
            let address = addressed.source.content_address()?;
            entries.push(BrowserManifestEntryView {
                name: entry.effective_name_with(&address),
                path: entry.path.clone(),
                size: entry.size,
                known_size: entry.known_size(),
                sha256: entry.sha256.map(hex::encode),
                kind: entry.source.kind().to_owned(),
                address: hex::encode(address),
                data_map,
            });
        }
        Ok(Self {
            name: manifest.name.clone(),
            torrent: manifest.torrent.as_ref().map(|t| BrowserTorrentView {
                info_hash_v1: t.info_hash_v1.map(hex::encode),
                info_hash_v2: t.info_hash_v2.map(hex::encode),
            }),
            entries,
        })
    }
}

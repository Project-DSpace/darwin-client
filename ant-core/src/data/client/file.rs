// Copyright 2026 Saorsa Labs Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Portable file metadata and events. Filesystem staging and finalization are native-only.

#[cfg(feature = "native")]
mod native;
use crate::data::client::envelope::{EnvelopeOptions, UploadEnvelope};
use crate::data::client::merkle::PaymentMode;
use ant_protocol::transport::{MultiAddr, PeerId};
use ant_protocol::XorName as ChunkAddress;
#[cfg(feature = "native")]
pub(crate) use native::long_path_safe;
#[cfg(feature = "native")]
pub(crate) use native::usable_memory_bytes;
#[cfg(feature = "native")]
pub use native::{
    file_data_map, forget_upload_record, ExternalChunkStore, ExternalPaymentInfo, FinalizeOutcome,
    FinalizeResume, MerkleFinalizeResume, PreparedUpload, UploadPayer, WaveFinalizeResume,
};
use self_encryption::DataMap;

/// Progress events emitted during file upload for UI feedback.
#[derive(Debug, Clone)]
pub enum UploadEvent {
    /// A chunk has been encrypted and spilled to disk.
    Encrypting { chunks_done: usize },
    /// File encryption complete.
    Encrypted { total_chunks: usize },
    /// Starting quote collection for a wave.
    QuotingChunks {
        wave: usize,
        total_waves: usize,
        chunks_in_wave: usize,
    },
    /// A chunk has been quoted (peer discovery + price received).
    /// This is the slow phase — each quote involves network round-trips.
    ChunkQuoted { quoted: usize, total: usize },
    /// A chunk has been stored on the network.
    ChunkStored { stored: usize, total: usize },
}

/// Progress events emitted during file download for UI feedback.
#[derive(Debug, Clone)]
pub enum DownloadEvent {
    /// Resolving hierarchical DataMap to discover real chunk count.
    ResolvingDataMap { total_map_chunks: usize },
    /// A DataMap chunk has been fetched during resolution.
    MapChunkFetched { fetched: usize },
    /// DataMap resolved — total data chunk count now known.
    DataMapResolved { total_chunks: usize },
    /// Data chunks are being fetched from the network.
    ChunksFetched { fetched: usize, total: usize },
}

/// File download result when peer-health diagnostics are enabled.
#[derive(Debug, Clone)]
pub struct FileDownloadWithPeerReport {
    /// Number of plaintext bytes written to the destination.
    pub bytes_written: u64,
    /// Per-file-chunk closest-peer GET results collected during the actual download.
    pub chunk_reports: Vec<FileChunkPeerReport>,
}

/// Closest-peer GET results for one file chunk.
#[derive(Debug, Clone)]
pub struct FileChunkPeerReport {
    /// 1-based chunk index in the resolved file DataMap.
    pub index: usize,
    /// Chunk address.
    pub address: ChunkAddress,
    /// All diagnostic GET sweeps attempted for this chunk.
    pub sweeps: Vec<FileChunkPeerSweepReport>,
}

/// One all-peer diagnostic GET sweep for a file chunk.
#[derive(Debug, Clone)]
pub struct FileChunkPeerSweepReport {
    /// 1-based attempt number for this chunk.
    pub attempt: usize,
    /// Whether this sweep happened during a deferred retry round.
    pub deferred_retry: bool,
    /// DHT lookup / sweep-level error, if the closest-peer group could not be queried.
    pub error: Option<String>,
    /// Per-peer results, sorted closest first.
    pub peers: Vec<FileChunkPeerReportPeer>,
}

/// One peer result in a [`FileChunkPeerReport`].
#[derive(Debug, Clone)]
pub struct FileChunkPeerReportPeer {
    /// Peer queried for the chunk.
    pub peer_id: PeerId,
    /// Known network addresses used for the peer.
    pub peer_addrs: Vec<MultiAddr>,
    /// XOR distance from `peer_id` to the chunk address.
    pub xor_distance: ChunkAddress,
    /// Whether this peer returned the chunk or why it did not.
    pub status: FileChunkPeerStatus,
}

/// Peer-level file chunk GET diagnostic status.
#[derive(Debug, Clone)]
pub enum FileChunkPeerStatus {
    /// The peer returned the chunk.
    Found { bytes: usize },
    /// The peer responded authoritatively that it does not store the chunk.
    NotFound,
    /// The peer did not respond before the timeout.
    Timeout { message: String },
    /// The transport/network path to the peer failed.
    NetworkError { message: String },
    /// Any other per-peer error.
    Error { message: String },
}

/// Whether the data map is published to the network for address-based retrieval.
///
/// A private upload stores only the data chunks and returns the `DataMap` to
/// the caller — only someone holding that `DataMap` can reconstruct the file.
/// A public upload additionally stores the serialized `DataMap` as a chunk on
/// the network, yielding a single chunk address that anyone can use to
/// retrieve the `DataMap` (via [`crate::data::Client::data_map_fetch`]) and then the file.
///
/// An envelope upload stores the data map, or for a private file a salted
/// hash of it, inside an envelope that also carries the uploader's choices
/// ([`EnvelopeOptions`]): which payment fields its listing shows, whether the
/// listing is in the index, and optional metadata. Nodes that support
/// listings record the envelope's payment, so the upload can be checked
/// against the chain and, in the index, found without its address. The
/// envelope is paid per chunk, in the same payment as the content where the
/// content is paid per chunk, and stored after every content chunk. Build the
/// visibility with [`EnvelopeOptions::into_visibility`], which picks
/// `Private` or `Public` when no envelope is needed.
///
/// The default is the envelope a file upload stores unless told otherwise:
/// private, not in the index, every payment field shown
/// (`Envelope(EnvelopeOptions::private())`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Visibility {
    /// Keep the data map local; only the holder can retrieve the file. No
    /// envelope is stored, so nothing records the upload's payment.
    Private,
    /// Publish the data map as a network chunk so anyone with the returned
    /// address can retrieve and decrypt the file.
    Public,
    /// Store the data map, or a salted hash of it, in an envelope.
    Envelope(EnvelopeOptions),
}

impl Default for Visibility {
    /// A private envelope with every payment field shown, as a file upload
    /// stores by default.
    fn default() -> Self {
        Self::Envelope(EnvelopeOptions::private())
    }
}

impl Visibility {
    /// The visibility uploads use: an envelope that isn't needed
    /// ([`EnvelopeOptions::needs_envelope`]) becomes `Private` or `Public`.
    #[must_use]
    pub fn normalized(self) -> Self {
        match self {
            Self::Envelope(options) => options.into_visibility(),
            other => other,
        }
    }

    /// The envelope choices, for an envelope upload.
    #[must_use]
    pub fn envelope_options(&self) -> Option<&EnvelopeOptions> {
        match self {
            Self::Envelope(options) => Some(options),
            _ => None,
        }
    }
}

/// Confidence attached to an [`UploadCostEstimate`]'s `storage_cost_atto`.
///
/// `estimate_upload_cost` prices a file by sampling a few of its chunk
/// addresses and extrapolating. When every sampled chunk is already stored
/// there is no live price to extrapolate from, so a `"0"` cost can mean either
/// "provably free" (the whole file was sampled) or only "probably free" (the
/// tail was unsampled). This lets callers tell those apart instead of treating
/// every `"0"` as unconditionally free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostEstimateConfidence {
    /// At least one sampled chunk returned a live quote; `storage_cost_atto`
    /// is extrapolated from a real per-chunk price. The normal case.
    #[default]
    PricedSample,
    /// Every chunk in the file was sampled and every one was already stored.
    /// `storage_cost_atto` is exactly `"0"` — the upload is genuinely free.
    VerifiedAllAlreadyStored,
    /// Every *sampled* chunk was already stored, but not all chunks were
    /// sampled. `storage_cost_atto` is `"0"` as a best-effort guess, or, from
    /// `Client::estimate_upload_cost_with_visibility`, the price of the one
    /// chunk the upload adds (its envelope or data map) when that was quoted;
    /// the real upload reconciles the true cost at payment time. Render this
    /// as "likely already stored", not a guaranteed price.
    AllSamplesAlreadyStoredIncomplete,
}

/// Estimated cost of uploading a file, returned by
/// [`crate::data::Client::estimate_upload_cost`].
///
/// Marked `#[non_exhaustive]` so adding a field later is not a breaking change
/// for downstream consumers that construct or pattern-match on this struct.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct UploadCostEstimate {
    /// Original file size in bytes.
    pub file_size: u64,
    /// Number of chunks the file would be split into (data chunks only,
    /// does not include the DataMap chunk added during public uploads).
    /// `Client::estimate_upload_cost_with_visibility` counts the data map
    /// or envelope chunk the upload adds too.
    pub chunk_count: usize,
    /// Estimated total storage cost in atto (token smallest unit).
    pub storage_cost_atto: String,
    /// Estimated gas cost in wei as a string. This is a rough heuristic
    /// based on chunk count and payment mode, NOT a live gas price query.
    pub estimated_gas_cost_wei: String,
    /// Payment mode that would be used.
    pub payment_mode: PaymentMode,
    /// How much to trust `storage_cost_atto`. See [`CostEstimateConfidence`].
    #[serde(default)]
    pub confidence: CostEstimateConfidence,
}

/// Result of a file upload: the `DataMap` needed to retrieve the file.
///
/// Marked `#[non_exhaustive]` so adding a new field in future is not a
/// breaking change for downstream consumers that construct or pattern-match
/// on this struct.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FileUploadResult {
    /// The data map containing chunk metadata for reconstruction.
    pub data_map: DataMap,
    /// SHA-256 of the uploaded plaintext, computed while it was read for
    /// encryption (no second pass). A standard whole-file hash that tools
    /// outside Autonomi can check; the DataMap's own hashes are per chunk.
    pub sha256: [u8; 32],
    /// Number of chunks stored on the network.
    pub chunks_stored: usize,
    /// Number of chunks that failed to store. Always 0 for a successful
    /// upload — partial-failure information is conveyed via
    /// [`crate::data::Error::PartialUpload`] instead.
    pub chunks_failed: usize,
    /// Total number of chunks in the upload, including chunks that were
    /// already stored and skipped. On full success this equals `chunks_stored`.
    pub total_chunks: usize,
    /// Which payment mode was actually used (not just requested).
    pub payment_mode_used: PaymentMode,
    /// Total storage cost paid in token units (atto). "0" if all chunks already existed.
    pub storage_cost_atto: String,
    /// Total gas cost in wei. 0 if no on-chain transactions were made.
    pub gas_cost_wei: u128,
    /// Chunk address of the serialized `DataMap`, set only for
    /// [`Visibility::Public`] uploads and envelope uploads readable by anyone
    /// (where it is the envelope's address). **`Some` means this address is
    /// retrievable from the network (via [`crate::data::Client::data_map_fetch`])**, not
    /// necessarily that *this* upload paid to store it — if the serialized
    /// `DataMap` hashed to a chunk that was already on the network (same
    /// file uploaded before; deterministic via self-encryption), the address
    /// is still returned but no storage payment was made for it.
    pub data_map_address: Option<[u8; 32]>,
    /// Sum of chunk-store RPC attempts across the upload
    /// (`>= chunks_stored` on full success; more if any chunk retried).
    /// `0` for paths that don't run the wave store loop.
    pub chunk_attempts_total: usize,
    /// Per-chunk store wall-clock in ms (length == `chunks_stored` on full
    /// success, empty for paths that don't run the wave store loop).
    pub store_durations_ms: Vec<u64>,
    /// Count of stored chunks that succeeded on each retry round
    /// (index 0 = first attempt, 1 = first retry, etc.). All zeros for
    /// paths that don't run the wave store loop.
    pub retries_histogram: [usize; 4],
    /// The envelope stored with an envelope upload, with its proof record.
    pub envelope: Option<UploadEnvelope>,
    /// What the upload did with a carried state; None when none was given.
    pub carried: Option<CarriedOutcome>,
}

/// Result of an upload of pieces a client encrypted on its own device
/// (`Client::file_upload_encrypted_with_payer`): what was stored and paid,
/// and the envelope. It holds no data map and no hash of the plaintext: the
/// client that encrypted the file keeps the data map, and the upload never
/// sees the plaintext. The fields mean what the same fields of
/// [`FileUploadResult`] mean.
///
/// Marked `#[non_exhaustive]` so adding a field later is not a breaking change
/// for downstream consumers.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EncryptedUploadResult {
    /// Number of records stored on the network: the pieces and the
    /// envelope, including those already stored.
    pub chunks_stored: usize,
    /// Total number of records in the upload: the distinct pieces of the
    /// body and the envelope. On success this equals `chunks_stored`.
    pub total_chunks: usize,
    /// Which payment mode was actually used (not just requested).
    pub payment_mode_used: PaymentMode,
    /// Total storage cost paid in token units (atto). "0" if all records
    /// already existed.
    pub storage_cost_atto: String,
    /// Total gas cost in wei. 0 if no on-chain transactions were made.
    pub gas_cost_wei: u128,
    /// Sum of record-store RPC attempts across the upload.
    pub chunk_attempts_total: usize,
    /// Per-record store wall-clock in ms.
    pub store_durations_ms: Vec<u64>,
    /// Count of stored records that succeeded on each retry round (index 0
    /// = first attempt, 1 = first retry, etc.).
    pub retries_histogram: [usize; 4],
    /// The private envelope stored after every piece, with its record, when
    /// the upload's choices need one. The record is not revealed: it holds
    /// no data map and no salt, so it opens nothing. The client that holds
    /// them reveals it (`ant_listings::EnvelopeProof::with_reveal`).
    pub envelope: Option<UploadEnvelope>,
    /// What the upload did with a carried state; None when none was given.
    pub carried: Option<CarriedOutcome>,
}

/// The start of the error an upload gives when it refuses a carried state
/// (`CarriedUploadOptions::state`, `UploadPayer::carried_state`): the
/// error is `Error::InvalidData` with this, a colon and the reason. A
/// carried state is refused whole, before anything is quoted, paid or
/// stored.
pub const CARRIED_STATE_REFUSED: &str = "carried upload state refused";

/// What an upload did with the carried state it was given.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct CarriedOutcome {
    /// The paid proofs in the carried state.
    pub proofs: usize,
    /// Of those, the proofs added to this upload's checkpoint by this run:
    /// proofs of this upload's records that its checkpoint did not hold. A
    /// resumed run that took them already adds none.
    pub taken: usize,
    /// The records of a carried payment not yet confirmed, settled through
    /// this upload's payer.
    pub reconciled: usize,
    /// Taken records that hold a different proof at the end: no storer
    /// accepted the carried proof, or its paid node had left the storers,
    /// and a new payment was made.
    pub paid_again: usize,
    /// Records the carried state held only an unpaid quote for, that hold
    /// a proof at the end: quoted and paid afresh.
    pub quoted_again: usize,
}

/// What a wallet upload that starts from a carried state is given
/// (`Client::file_upload_carried`).
///
/// Give a carried state to one client, once, and carry the newest state: a
/// client that ran with a carried state and stopped holds newer proofs and
/// marks in its own checkpoint, which `state_saved` handed out.
#[cfg(feature = "native")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CarriedUploadOptions {
    /// How the upload is shown: by default the private envelope a file
    /// upload stores ([`Visibility::default`]).
    pub visibility: Visibility,
    /// How the upload is paid: by default per chunk
    /// ([`PaymentMode::default`]).
    pub mode: PaymentMode,
    /// Where progress events are sent, if anywhere.
    pub progress: Option<tokio::sync::mpsc::Sender<UploadEvent>>,
    /// The carried state: the bytes `UploadState::checkpoint` writes, as
    /// another client's `UploadPayer::state_saved` gave them. Give one
    /// state to one client at a time.
    pub state: Vec<u8>,
}

#[cfg(feature = "native")]
impl CarriedUploadOptions {
    /// Options for an upload that starts from the carried `state`, every
    /// other field at its default. A caller outside this crate sets the
    /// other fields on the value this returns.
    #[must_use]
    pub fn new(state: Vec<u8>) -> Self {
        Self {
            visibility: Visibility::default(),
            mode: PaymentMode::default(),
            progress: None,
            state,
        }
    }
}

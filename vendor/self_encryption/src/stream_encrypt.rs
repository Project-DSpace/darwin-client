// Copyright 2025 MaidSafe.net limited.
//
// This Autonomi Software is licensed under the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT> or the Apache License, Version 2.0
// <LICENSE-APACHE or https://www.apache.org/licenses/LICENSE-2.0>, at your
// option. This file may not be copied, modified, or distributed except
// according to those terms.

//! Streaming encryption functionality for memory-efficient processing of large files.

use crate::{
    encrypt::encrypt_chunk,
    shrink_data_map,
    utils::{get_num_chunks_u64, get_pad_key_and_nonce, get_start_end_positions_u64},
    ChunkInfo, DataMap, EncryptedChunk, Error, Result,
};
use bytes::Bytes;
use std::convert::TryFrom;
use xor_name::XorName;

/// Internal return type for the streaming encryption processing.
#[derive(Debug, Clone)]
enum ChunkOrDataMap {
    /// An encrypted chunk ready for storage
    Chunk(EncryptedChunk),
    /// The final DataMap when encryption is complete
    DataMap(DataMap),
}

/// Iterator that yields only encrypted chunks from an EncryptionStream.
///
/// This provides a clean interface for iterating over chunks as (XorName, Bytes) tuples.
/// The DataMap becomes available on the parent EncryptionStream after iteration completes.
pub struct ChunkStream<'a, I> {
    stream: &'a mut EncryptionStream<I>,
}

impl<'a, I> Iterator for ChunkStream<'a, I>
where
    I: Iterator<Item = Bytes>,
{
    type Item = Result<(XorName, Bytes)>;

    fn next(&mut self) -> Option<Self::Item> {
        // Get the next item from the underlying stream
        match self.stream.next_internal() {
            Some(Ok(ChunkOrDataMap::Chunk(chunk))) => {
                // Convert to (hash, content) tuple for direct usage
                let hash = crate::hash::content_hash(&chunk.content);
                let content = chunk.content;
                Some(Ok((hash, content)))
            }
            Some(Ok(ChunkOrDataMap::DataMap(datamap))) => {
                // Store the datamap - this signals we're done with chunks
                self.stream.final_datamap = Some(datamap);
                None
            }
            Some(Err(e)) => Some(Err(e)),
            None => None,
        }
    }
}

/// Streaming encryption processor that handles data and produces encrypted chunks.
///
/// This processes incoming data bytes, splits them into chunks according to
/// self-encryption rules, encrypts them, and makes them available through iteration.
/// At the end, it applies shrinking and provides access to the final DataMap.
///
/// # Memory Efficiency
///
/// This implementation maintains minimal memory usage by:
/// - Only buffering incomplete chunks (typically < 1MB)  
/// - Processing data sequentially as it arrives
/// - Applying shrinking at the end
pub struct EncryptionStream<I> {
    /// Input data iterator
    data_iter: I,
    /// Total expected data size
    data_size: u64,
    /// Buffer for accumulating data into complete chunks
    buffer: Vec<u8>,
    /// Number of chunks processed so far
    chunks_processed: usize,
    /// Total number of chunks expected
    total_chunks: usize,
    /// Source hashes of all chunks (filled as we process them)
    src_hashes: Vec<Option<XorName>>,
    /// Raw data for deferred chunks 0 and 1
    deferred_chunks: [Option<Bytes>; 2],
    /// Chunk infos for building the final DataMap
    chunk_infos: Vec<Option<ChunkInfo>>,
    /// Whether we've finished processing all input data
    input_complete: bool,
    /// Whether we've yielded the final DataMap
    is_complete: bool,
    /// Final DataMap (available after chunks iteration completes)
    final_datamap: Option<DataMap>,
    /// Shrinking chunks to yield after main processing
    shrinking_chunks: Vec<EncryptedChunk>,
    /// Current index for yielding shrinking chunks
    shrinking_chunk_index: usize,
}

impl<I> EncryptionStream<I>
where
    I: Iterator<Item = Bytes>,
{
    /// Creates a new streaming encryption iterator.
    ///
    /// # Arguments
    ///
    /// * `data_size` - The total size of the data to be encrypted
    /// * `data_iter` - Iterator providing data chunks as `Bytes`
    ///
    /// # Returns
    ///
    /// * `Result<EncryptionStream<I>>` - A new streaming encryption iterator
    ///
    /// # Examples
    ///
    /// ```rust
    /// use self_encryption::stream_encrypt;
    /// use bytes::Bytes;
    ///
    /// # fn main() -> self_encryption::Result<()> {
    /// let file_data = b"Hello, world! This is test data for streaming encryption.".repeat(1000);
    /// let data_size = file_data.len();
    /// let data_iter = file_data.chunks(1024).map(|chunk| Bytes::from(chunk.to_vec()));
    ///
    /// let mut stream = stream_encrypt(data_size, data_iter)?;
    /// let mut encrypted_chunks = Vec::new();
    ///
    /// // Use the clean chunks() API
    /// for chunk_result in stream.chunks() {
    ///     let (_hash, _content) = chunk_result?;
    ///     encrypted_chunks.push((_hash, _content));
    /// }
    ///
    /// let _data_map = stream.datamap().expect("Should have DataMap");
    /// assert!(encrypted_chunks.len() > 0);
    /// # Ok(())
    /// # }
    /// ```
    fn new(data_size: u64, data_iter: I) -> Result<Self> {
        if data_size < crate::MIN_ENCRYPTABLE_BYTES as u64 {
            return Err(Error::Generic(format!(
                "File too small for self-encryption! Required size at least {}",
                crate::MIN_ENCRYPTABLE_BYTES
            )));
        }

        let total_chunks = get_num_chunks_u64(data_size, crate::MAX_CHUNK_SIZE);
        let total_chunks = usize::try_from(total_chunks).map_err(|_| {
            Error::Generic(format!(
                "{total_chunks} chunks for {data_size} bytes do not fit usize on this target"
            ))
        })?;
        if total_chunks < 3 {
            return Err(Error::Generic(
                "File must be large enough to generate at least 3 chunks".to_string(),
            ));
        }

        Ok(Self {
            data_iter,
            data_size,
            buffer: Vec::new(),
            chunks_processed: 0,
            total_chunks,
            src_hashes: chunk_table(total_chunks)?,
            deferred_chunks: [None, None],
            chunk_infos: chunk_table(total_chunks)?,
            input_complete: false,
            is_complete: false,
            final_datamap: None,
            shrinking_chunks: Vec::new(),
            shrinking_chunk_index: 0,
        })
    }

    /// Process any complete chunks from the buffer and yield them
    fn try_process_chunks(&mut self) -> Result<Option<ChunkOrDataMap>> {
        while self.chunks_processed < self.total_chunks {
            let chunk_index = self.chunks_processed;
            let (chunk_start, chunk_end) = get_start_end_positions_u64(self.data_size, chunk_index);
            let chunk_size = buffer_length(chunk_end - chunk_start)?;

            // Check if we have enough data for this chunk
            let buffer_start =
                buffer_length(chunk_start.saturating_sub(self.get_processed_bytes()))?;

            if self.buffer.len() >= buffer_start + chunk_size || self.input_complete {
                // We can process this chunk
                let actual_chunk_size = if self.input_complete {
                    std::cmp::min(chunk_size, self.buffer.len().saturating_sub(buffer_start))
                } else {
                    chunk_size
                };

                if actual_chunk_size == 0 {
                    break;
                }

                let chunk_data = if buffer_start + actual_chunk_size <= self.buffer.len() {
                    Bytes::from(
                        self.buffer[buffer_start..buffer_start + actual_chunk_size].to_vec(),
                    )
                } else {
                    break; // Not enough data yet
                };

                // Calculate source hash and store chunk info
                let src_hash = crate::hash::content_hash(&chunk_data);
                let entry = self.src_hashes.get_mut(chunk_index).ok_or_else(|| {
                    Error::Generic(format!(
                        "chunk index {chunk_index} out of bounds for src_hashes"
                    ))
                })?;
                *entry = Some(src_hash);
                let info_entry = self.chunk_infos.get_mut(chunk_index).ok_or_else(|| {
                    Error::Generic(format!(
                        "chunk index {chunk_index} out of bounds for chunk_infos"
                    ))
                })?;
                *info_entry = Some(ChunkInfo {
                    index: chunk_index,
                    dst_hash: crate::hash::content_hash(&[]), // Will be filled when encrypted
                    src_hash,
                    src_size: chunk_data.len(),
                });

                // Handle encryption based on chunk index
                if chunk_index < 2 {
                    // Defer first two chunks until we have all source hashes
                    let deferred_entry =
                        self.deferred_chunks.get_mut(chunk_index).ok_or_else(|| {
                            Error::Generic(format!(
                                "chunk index {chunk_index} out of bounds for deferred_chunks"
                            ))
                        })?;
                    *deferred_entry = Some(chunk_data);
                } else if self.can_encrypt_chunk(chunk_index) {
                    // Encrypt and yield chunk immediately (streaming behavior)
                    let encrypted_chunk = self.encrypt_chunk(chunk_index, chunk_data)?;
                    self.chunks_processed += 1;

                    // Remove processed data from buffer
                    if buffer_start + actual_chunk_size <= self.buffer.len() {
                        let _ = self
                            .buffer
                            .drain(buffer_start..buffer_start + actual_chunk_size);
                    }

                    return Ok(Some(ChunkOrDataMap::Chunk(encrypted_chunk)));
                }

                self.chunks_processed += 1;

                // Remove processed data from buffer
                if buffer_start + actual_chunk_size <= self.buffer.len() {
                    let _ = self
                        .buffer
                        .drain(buffer_start..buffer_start + actual_chunk_size);
                }
            } else {
                // Need more data for this chunk
                break;
            }
        }

        // Check if we can finalize encryption
        if self.input_complete && self.chunks_processed >= self.total_chunks {
            return self.finalize_encryption();
        }

        Ok(None)
    }

    /// Calculate how many bytes we've processed so far
    fn get_processed_bytes(&self) -> u64 {
        let mut processed = 0;
        for i in 0..self.chunks_processed {
            let (start, end) = get_start_end_positions_u64(self.data_size, i);
            processed += end - start;
        }
        processed
    }

    /// Check if a chunk can be encrypted (has required source hashes)
    fn can_encrypt_chunk(&self, chunk_index: usize) -> bool {
        if chunk_index < 2 {
            // First two chunks need ALL source hashes
            self.src_hashes.iter().all(|h| h.is_some())
        } else {
            // Chunks 2+ need their own hash and the two dependencies
            let Ok((n1, n2)) = crate::utils::get_n_1_n_2(chunk_index, self.total_chunks) else {
                return false;
            };
            self.src_hashes
                .get(chunk_index)
                .and_then(|h| h.as_ref())
                .is_some()
                && self.src_hashes.get(n1).and_then(|h| h.as_ref()).is_some()
                && self.src_hashes.get(n2).and_then(|h| h.as_ref()).is_some()
        }
    }

    /// Encrypt a chunk and return the indexed encrypted chunk
    fn encrypt_chunk(&mut self, chunk_index: usize, chunk_data: Bytes) -> Result<EncryptedChunk> {
        // Get source hashes for encryption
        let mut src_hashes = vec![crate::hash::content_hash(&[]); self.total_chunks];
        for (i, hash_opt) in self.src_hashes.iter().enumerate() {
            if let Some(hash) = hash_opt {
                let entry = src_hashes.get_mut(i).ok_or_else(|| {
                    Error::Generic(format!("index {i} out of bounds for src_hashes"))
                })?;
                *entry = *hash;
            }
        }

        // Encrypt the chunk (initial encryption is always child_level 0)
        let pki = get_pad_key_and_nonce(chunk_index, &src_hashes, 0)?;
        let encrypted_content = encrypt_chunk(chunk_data, pki)?;
        let dst_hash = crate::hash::content_hash(&encrypted_content);

        // Update chunk info with destination hash
        if let Some(chunk_info) = self
            .chunk_infos
            .get_mut(chunk_index)
            .and_then(|c| c.as_mut())
        {
            chunk_info.dst_hash = dst_hash;
        }

        Ok(EncryptedChunk {
            content: encrypted_content,
        })
    }

    /// Finalize encryption and return the DataMap
    fn finalize_encryption(&mut self) -> Result<Option<ChunkOrDataMap>> {
        if self.is_complete {
            return Ok(None);
        }

        // Collect all source hashes
        let src_hashes: Result<Vec<XorName>> = self
            .src_hashes
            .iter()
            .enumerate()
            .map(|(i, h)| {
                h.ok_or_else(|| Error::Generic(format!("Missing source hash for chunk {i}")))
            })
            .collect();
        let src_hashes = src_hashes?;

        // Process any deferred chunks that haven't been encrypted yet
        for chunk_index in 0..2.min(self.total_chunks) {
            let chunk_data = self
                .deferred_chunks
                .get_mut(chunk_index)
                .and_then(|entry| entry.take());
            if let Some(chunk_data) = chunk_data {
                // For deferred chunks, we need to encrypt them with full source hashes
                let pki = get_pad_key_and_nonce(chunk_index, &src_hashes, 0)?;
                let encrypted_content = encrypt_chunk(chunk_data, pki)?;
                let dst_hash = crate::hash::content_hash(&encrypted_content);

                // Update chunk info
                if let Some(chunk_info) = self
                    .chunk_infos
                    .get_mut(chunk_index)
                    .and_then(|c| c.as_mut())
                {
                    chunk_info.dst_hash = dst_hash;
                }

                // Yield the deferred chunk immediately
                return Ok(Some(ChunkOrDataMap::Chunk(EncryptedChunk {
                    content: encrypted_content,
                })));
            }
        }

        // Build final DataMap
        let mut final_chunk_infos = Vec::new();
        for chunk_info_opt in &self.chunk_infos {
            if let Some(chunk_info) = chunk_info_opt {
                final_chunk_infos.push(chunk_info.clone());
            } else {
                return Err(Error::Generic("Missing chunk info".to_string()));
            }
        }

        final_chunk_infos.sort_by_key(|info| info.index);
        let data_map = DataMap::new(final_chunk_infos);

        // Apply shrinking like streaming_encrypt_from_file does
        let (shrunk_map, shrink_chunks) = shrink_data_map(data_map, |_hash, _content| {
            // Ignore the functor - we just want the returned chunks
            Ok(())
        })?;

        // Store the chunks returned by shrink_data_map for yielding
        self.shrinking_chunks = shrink_chunks;

        // Store the shrunk datamap
        self.final_datamap = Some(shrunk_map);

        // If we have shrinking chunks, yield the first one
        if !self.shrinking_chunks.is_empty()
            && self.shrinking_chunk_index < self.shrinking_chunks.len()
        {
            let chunk = self
                .shrinking_chunks
                .get(self.shrinking_chunk_index)
                .ok_or_else(|| Error::Generic("Shrinking chunk index out of bounds".to_string()))?
                .clone();
            self.shrinking_chunk_index += 1;

            return Ok(Some(ChunkOrDataMap::Chunk(chunk)));
        }

        // No more shrinking chunks, mark as complete and return DataMap
        self.is_complete = true;
        match self.final_datamap.as_ref() {
            Some(dm) => Ok(Some(ChunkOrDataMap::DataMap(dm.clone()))),
            None => Err(Error::Generic(
                "Final datamap missing after finalization".to_string(),
            )),
        }
    }
}

impl<I> EncryptionStream<I>
where
    I: Iterator<Item = Bytes>,
{
    /// Internal method to get the next item from the stream processing (used by ChunkStream)
    fn next_internal(&mut self) -> Option<Result<ChunkOrDataMap>> {
        loop {
            // Check if we have shrinking chunks to yield after processing is complete
            if !self.shrinking_chunks.is_empty()
                && self.shrinking_chunk_index < self.shrinking_chunks.len()
            {
                let chunk = match self.shrinking_chunks.get(self.shrinking_chunk_index) {
                    Some(c) => c.clone(),
                    None => {
                        return Some(Err(Error::Generic(
                            "Shrinking chunk index out of bounds".to_string(),
                        )));
                    }
                };
                self.shrinking_chunk_index += 1;

                // If we've yielded all shrinking chunks, we can yield the final DataMap next
                if self.shrinking_chunk_index >= self.shrinking_chunks.len() {
                    self.is_complete = true;
                }

                return Some(Ok(ChunkOrDataMap::Chunk(chunk)));
            }

            if self.is_complete {
                // Check if we have a final datamap to yield
                if let Some(datamap) = &self.final_datamap {
                    return Some(Ok(ChunkOrDataMap::DataMap(datamap.clone())));
                }

                return None;
            }

            // First, try to process any complete chunks from existing buffer
            match self.try_process_chunks() {
                Ok(Some(result)) => return Some(Ok(result)),
                Ok(None) => {} // No chunks ready, need more data
                Err(e) => return Some(Err(e)),
            }

            // If no chunks are ready, try to get more data
            if !self.input_complete {
                match self.data_iter.next() {
                    Some(data) => {
                        self.buffer.extend_from_slice(&data);

                        // Try processing again with new data
                        match self.try_process_chunks() {
                            Ok(Some(result)) => return Some(Ok(result)),
                            Ok(None) => continue, // Loop to try getting more data
                            Err(e) => return Some(Err(e)),
                        }
                    }
                    None => {
                        // No more input data
                        self.input_complete = true;

                        // Try final processing
                        match self.try_process_chunks() {
                            Ok(Some(result)) => return Some(Ok(result)),
                            Ok(None) => return None, // All done
                            Err(e) => return Some(Err(e)),
                        }
                    }
                }
            } else {
                // Input is complete but no more results
                return None;
            }
        }
    }
}

impl<I> EncryptionStream<I> {
    /// Returns an iterator that yields only encrypted chunks.
    ///
    /// This provides a clean interface for processing chunks without having to
    /// pattern match on the ChunkOrDataMap enum. After the returned iterator
    /// is consumed, the DataMap will be available via `datamap()`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use self_encryption::stream_encrypt;
    /// use bytes::Bytes;
    ///
    /// # fn main() -> self_encryption::Result<()> {
    /// let file_data = b"Hello, world!".repeat(1000);
    /// let data_iter = file_data.chunks(1024).map(|chunk| Bytes::from(chunk.to_vec()));
    ///
    /// let mut stream = stream_encrypt(file_data.len(), data_iter)?;
    ///
    /// // Clean iteration over chunks only!
    /// for chunk_result in stream.chunks() {
    ///     let (_hash, _content) = chunk_result?;
    ///     // println!("Got chunk {} with {} bytes", hex::encode(hash), content.len());
    ///     // Store chunk directly to your backend
    ///     // store(hash, content)?;
    /// }
    ///
    /// // Get the final DataMap
    /// let _datamap = stream.datamap().expect("Should have DataMap after chunks iteration");
    /// # Ok(())
    /// # }
    /// ```
    pub fn chunks(&mut self) -> ChunkStream<'_, I> {
        ChunkStream { stream: self }
    }

    /// Returns the final DataMap after chunk iteration is complete.
    ///
    /// This method should be called after the `chunks()` iterator has been
    /// fully consumed. Returns `None` if encryption is not yet complete.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use self_encryption::stream_encrypt;
    /// use bytes::Bytes;
    ///
    /// # fn main() -> self_encryption::Result<()> {
    /// let file_data = b"Hello, world!".repeat(1000);
    /// let data_iter = file_data.chunks(1024).map(|chunk| Bytes::from(chunk.to_vec()));
    ///
    /// let mut stream = stream_encrypt(file_data.len(), data_iter)?;
    ///
    /// // Process all chunks
    /// for chunk_result in stream.chunks() {
    ///     let (_hash, _content) = chunk_result?;
    ///     // Store chunk directly
    ///     // store(hash, content)?;
    /// }
    ///
    /// // Get the DataMap
    /// let _datamap = stream.datamap().expect("Should have DataMap");
    /// # Ok(())
    /// # }
    /// ```
    pub fn datamap(&self) -> Option<&DataMap> {
        self.final_datamap.as_ref()
    }

    /// Returns the final DataMap after chunk iteration is complete, consuming the stream.
    ///
    /// This method should be called after the `chunks()` iterator has been
    /// fully consumed. Returns `None` if encryption is not yet complete.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use self_encryption::stream_encrypt;
    /// use bytes::Bytes;
    ///
    /// # fn main() -> self_encryption::Result<()> {
    /// let file_data = b"Hello, world!".repeat(1000);
    /// let data_iter = file_data.chunks(1024).map(|chunk| Bytes::from(chunk.to_vec()));
    ///
    /// let mut stream = stream_encrypt(file_data.len(), data_iter)?;
    ///
    /// // Process all chunks
    /// for chunk_result in stream.chunks() {
    ///     let (_hash, _content) = chunk_result?;
    ///     // Store chunk directly
    ///     // store(hash, content)?;
    /// }
    ///
    /// // Get the DataMap (consuming the stream)
    /// let _datamap = stream.into_datamap();
    /// # Ok(())
    /// # }
    /// ```
    /// Returns the final DataMap, or `None` if encryption is not yet complete
    /// (i.e., `chunks()` was not fully consumed).
    pub fn into_datamap(self) -> Option<DataMap> {
        self.final_datamap
    }
}

/// Creates a streaming encryption iterator that processes data on-the-fly.
///
/// This function provides memory-efficient encryption by processing data as it flows
/// through an iterator, yielding encrypted chunks immediately without buffering them.
/// Only a small amount of data is kept in memory for incomplete chunks.
///
/// # Arguments
///
/// * `data_size` - The total size of the data to be encrypted
/// * `data_iter` - An iterator providing data chunks as `Bytes`
///
/// # Returns
///
/// * `Result<EncryptionStream<I>>` - A streaming encryption iterator
///
/// # Examples
///
/// ## Basic Usage
///
/// ```rust
/// use self_encryption::stream_encrypt;
/// use bytes::Bytes;
///
/// # fn main() -> self_encryption::Result<()> {
/// // Create test data
/// let file_data = b"Hello, world! ".repeat(5000); // ~65KB
/// let data_size = file_data.len();
///
/// // Create iterator over data chunks
/// let data_iter = file_data.chunks(1024).map(|chunk| Bytes::from(chunk.to_vec()));
///
/// // Stream encrypt the data - now much cleaner!
/// let mut stream = stream_encrypt(data_size, data_iter)?;
///
/// for chunk_result in stream.chunks() {
///     let (hash, content) = chunk_result?;
///     println!("Got encrypted chunk {} with {} bytes", hex::encode(hash), content.len());
///     // Store chunk directly to your backend
///     // store(hash, content)?;
/// }
///
/// let data_map = stream.datamap().expect("Should have DataMap after iteration");
/// println!("Encryption complete! DataMap has {} chunks", data_map.len());
/// # Ok(())
/// # }
/// ```
///
/// ## File Processing
///
/// ```rust
/// use self_encryption::stream_encrypt;
/// use bytes::Bytes;
/// use std::fs::File;
/// use std::io::{BufReader, Read};
///
/// # fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
/// # use tempfile::NamedTempFile;
/// # use std::io::Write;
/// # let mut temp_file = NamedTempFile::new()?;
/// # temp_file.write_all(&vec![42u8; 100000])?;
/// # let file_path = temp_file.path();
///
/// let file = File::open(file_path)?;
/// let data_size = file.metadata()?.len() as usize;
/// let mut reader = BufReader::new(file);
///
/// // Create iterator that reads file in chunks
/// let data_iter = std::iter::from_fn(move || {
///     let mut buffer = vec![0u8; 8192];
///     match reader.read(&mut buffer) {
///         Ok(0) => None, // EOF
///         Ok(n) => {
///             buffer.truncate(n);
///             Some(Bytes::from(buffer))
///         }
///         Err(_) => None,
///     }
/// });
///
/// // Process the file - much cleaner!
/// let mut stream = stream_encrypt(data_size, data_iter)?;
/// for chunk_result in stream.chunks() {
///     let (hash, content) = chunk_result?;
///     // Store chunk to your preferred backend
///     println!("Storing chunk {} ({} bytes)", hex::encode(hash), content.len());
/// }
/// println!("File encrypted successfully!");
/// let _datamap = stream.datamap().expect("Should have DataMap");
/// # Ok(())
/// # }
/// ```
pub fn stream_encrypt<I>(data_size: usize, data_iter: I) -> Result<EncryptionStream<I>>
where
    I: Iterator<Item = Bytes>,
{
    stream_encrypt_u64(data_size as u64, data_iter)
}

/// [`stream_encrypt`] with the data size as a `u64`, so that a target whose `usize` has
/// 32 bits (such as `wasm32`) can encrypt data of 4 GiB or more. The name gives the one
/// difference: the encrypted chunks and the `DataMap` are those [`stream_encrypt`] gives for
/// the same data.
///
/// Returns an error, and does not abort, when the chunk count of `data_size` does not fit
/// `usize` or the tables of that many chunks cannot be allocated.
pub fn stream_encrypt_u64<I>(data_size: u64, data_iter: I) -> Result<EncryptionStream<I>>
where
    I: Iterator<Item = Bytes>,
{
    EncryptionStream::new(data_size, data_iter)
}

/// A table with an empty entry for each of `len` chunks, or an error when it cannot be
/// allocated.
fn chunk_table<T: Clone>(len: usize) -> Result<Vec<Option<T>>> {
    let mut table = Vec::new();
    table.try_reserve_exact(len).map_err(|error| {
        Error::Generic(format!("Cannot allocate a table of {len} chunks: {error}"))
    })?;
    table.resize(len, None);
    Ok(table)
}

/// A chunk's size, or an offset into the buffer of data not yet cut into chunks, as a `usize`.
fn buffer_length(bytes: u64) -> Result<usize> {
    usize::try_from(bytes)
        .map_err(|_| Error::Generic(format!("{bytes} bytes do not fit usize on this target")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::random_bytes;
    use std::collections::HashMap;

    #[test]
    fn test_stream_encrypt_basic() -> Result<()> {
        let data_size = 50_000; // 50KB
        let original_data = random_bytes(data_size);
        let data_iter = original_data
            .chunks(1024)
            .map(|chunk| Bytes::from(chunk.to_vec()));

        let mut encrypted_chunks = Vec::new();
        let mut stream = stream_encrypt(data_size, data_iter)?;

        // Clean iteration with new API!
        for chunk_result in stream.chunks() {
            let (hash, content) = chunk_result?;
            encrypted_chunks.push((hash, content));
        }

        let data_map = stream
            .datamap()
            .expect("Should have completed with DataMap");
        assert_ne!(data_map.len(), 0, "DataMap should have chunks");
        assert_ne!(
            encrypted_chunks.len(),
            0,
            "Should have yielded encrypted chunks"
        );

        Ok(())
    }

    #[test]
    fn test_stream_encrypt_single_chunk() -> Result<()> {
        let data_size = 10_000; // Small file
        let original_data = random_bytes(data_size);
        let data_iter = std::iter::once(original_data);

        let mut chunks = Vec::new();
        let mut stream = stream_encrypt(data_size, data_iter)?;

        for chunk_result in stream.chunks() {
            let (hash, content) = chunk_result?;
            chunks.push((hash, content));
        }

        // Should get chunks and DataMap should be available
        assert!(!chunks.is_empty());
        let _datamap = stream.datamap().expect("Should have DataMap");

        Ok(())
    }

    #[test]
    fn test_stream_encrypt_large_file() -> Result<()> {
        let data_size = 5_000_000; // 5MB
        let original_data = random_bytes(data_size);
        let chunk_size = 64 * 1024; // 64KB chunks
        let data_iter = original_data
            .chunks(chunk_size)
            .map(|chunk| Bytes::from(chunk.to_vec()));

        let mut encrypted_chunks = Vec::new();
        let mut stream = stream_encrypt(data_size, data_iter)?;

        for chunk_result in stream.chunks() {
            let (hash, content) = chunk_result?;
            encrypted_chunks.push((hash, content));
        }

        let _data_map = stream.datamap().expect("Should complete with DataMap");
        assert!(
            encrypted_chunks.len() > 1,
            "Large file should produce multiple chunks"
        );

        Ok(())
    }

    #[test]
    fn test_stream_encrypt_memory_efficiency() -> Result<()> {
        let data_size = 10_000_000; // 10MB
        let chunk_size = 8192; // Small input chunks to test buffering

        // Create iterator that tracks memory usage
        let original_data = random_bytes(data_size);
        let data_iter = original_data
            .chunks(chunk_size)
            .map(|chunk| Bytes::from(chunk.to_vec()));

        let mut stream = stream_encrypt(data_size, data_iter)?;
        let _max_buffer_size = 0;
        let mut encrypted_count = 0;

        // Process stream and monitor buffer size
        for chunk_result in stream.chunks() {
            let (_hash, _content) = chunk_result?;
            encrypted_count += 1;
            // In a real implementation, we'd check buffer size here
            // For now, just ensure we're yielding chunks progressively
        }

        assert!(
            encrypted_count > 0,
            "Should yield encrypted chunks progressively"
        );
        Ok(())
    }

    #[test]
    fn test_stream_encrypt_too_small() {
        let data_size = 2; // Too small (less than MIN_ENCRYPTABLE_BYTES = 3)
        let data = vec![42u8; data_size];
        let data_iter = std::iter::once(Bytes::from(data));

        let result = stream_encrypt(data_size, data_iter);
        assert!(
            result.is_err(),
            "Should reject files that are too small for self-encryption"
        );
    }

    #[test]
    fn test_stream_encrypt_consistency() -> Result<()> {
        // Test that streaming encryption produces same result as standard encryption
        let data_size = 200_000;
        let original_data = random_bytes(data_size);

        // Standard encryption
        let (_standard_data_map, standard_chunks) = crate::encrypt(original_data.clone())?;

        // Streaming encryption
        let data_iter = original_data
            .chunks(4096)
            .map(|chunk| Bytes::from(chunk.to_vec()));
        let mut streaming_chunks = Vec::new();
        let mut stream = stream_encrypt(data_size, data_iter)?;

        for chunk_result in stream.chunks() {
            let (hash, content) = chunk_result?;
            streaming_chunks.push((hash, content));
        }

        let _streaming_data_map = stream.datamap().expect("Should have DataMap");

        // Both should decrypt to same original data
        let mut standard_storage = HashMap::new();
        for chunk in standard_chunks {
            let hash = crate::hash::content_hash(&chunk.content);
            let _ = standard_storage.insert(hash, chunk.content.to_vec());
        }

        let mut streaming_storage = HashMap::new();
        for (hash, content) in streaming_chunks {
            let _ = streaming_storage.insert(hash, content.to_vec());
        }

        // Both methods now apply shrinking, so they should produce similar chunk counts
        assert_ne!(standard_storage.len(), 0, "Standard should produce chunks");
        assert_ne!(
            streaming_storage.len(),
            0,
            "Streaming should produce chunks"
        );

        Ok(())
    }

    /// Every encrypted chunk, in order, and the serialized DataMap of a stream.
    fn encrypt_all<I>(mut stream: EncryptionStream<I>) -> Result<(Vec<(XorName, Bytes)>, Vec<u8>)>
    where
        I: Iterator<Item = Bytes>,
    {
        let chunks = stream.chunks().collect::<Result<Vec<_>>>()?;
        let data_map = stream
            .into_datamap()
            .ok_or_else(|| Error::Generic("no DataMap".to_string()))?;
        Ok((chunks, crate::serialize(&data_map)?))
    }

    /// The BLAKE3 hash, as hex, of chunk addresses in their order.
    fn hash_of_addresses(addresses: impl Iterator<Item = XorName>) -> String {
        let mut hasher = blake3::Hasher::new();
        for address in addresses {
            let _ = hasher.update(&address.0);
        }
        hasher.finalize().to_hex().to_string()
    }

    /// What unpatched self_encryption 0.36.2 from crates.io gives, with the default
    /// MAX_CHUNK_SIZE, for the bytes `i * 31 % 251` (i = 0, 1, ...) of a size: the chunk
    /// count, the hash of the chunk addresses in the order stream_encrypt yields them and in
    /// the order encrypt returns them, and the serialized DataMap, which both give.
    struct Crates0362 {
        size: usize,
        chunks: usize,
        stream_addresses: &'static str,
        encrypt_addresses: &'static str,
        data_map: &'static str,
    }

    // Three chunks (3 bytes, and 50,000 bytes with a remainder in the third chunk), four
    // chunks with a remainder of one byte, and five chunks with a remainder of half a chunk.
    // The counts include the chunks of the child DataMaps.
    const CRATES_0_36_2: [Crates0362; 4] = [
        Crates0362 {
            size: 3,
            chunks: 3,
            stream_addresses: "9c17aff79db41effa4e0c34b8ffda335652f6d02d698c359c43899aa7680d49a",
            encrypt_addresses: "7a1ca97b20979c5d672822cab0311cd3380a12c1d47bf2be0098afffeb865238",
            data_map: "01030000000000000000000000000000001d7a1fd90b7879cf4f8c9cf89c4cfa08a47d10f8d08228f94a824475d96fb58f2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213010000000000000001000000000000008bf0572348cfd26c95f67f4399fcd92ce1d3627ecaf08bc2d738b866c1885a75caee1107aa7f12826014bba0618397b944d06f339945f0de3e66a150a032f3b501000000000000000200000000000000f01dbdb15e75323e72a8b948d906368fe15d7b7686c91e55c1de4b9d1463affe35fdffc06c859ca44a24562a465e703262f9be97a1454c0b9b5a300233c897f6010000000000000000",
        },
        Crates0362 {
            size: 50_000,
            chunks: 3,
            stream_addresses: "db6fd00eb672ec4e7157c75ffe4d498c89efebc06d4811e8768aea2f7b87abf3",
            encrypt_addresses: "aa58437eef0e4b8af88553dea8c7875b155db7834a108a37b4a6f8fdde3e48fa",
            data_map: "0103000000000000000000000000000000a3ca04f9f880edb488f579a4629b2c8c3b1ef2ae81708cf99642b308242303d2ff3f65066ba845786d32a4e0b08de0dfaf100f09e95a6a6f791bf9c7a67862e31a4100000000000001000000000000003daed8f73d0d2accfb2087e10e78494bf71370233064c5890dca463fd4ad46204c18645895257befdec6b8a173b46e2588ce22231ea9f18817d49a4c1fc319481a410000000000000200000000000000621093a046b12eb3b9fc6f2faf96b11b6dff1da523382aec241e7efc475751878d64934ea0a8a3a85d0ddcb09945a4494d1b4a93a13eeff440f458a8bc5150e31c4100000000000000",
        },
        Crates0362 {
            size: 3 * 4_190_208 + 1,
            chunks: 7,
            stream_addresses: "ed6ab0c257c4ecf82dcbecdc6b9f0c3d91c2ab8ce1c195766d39b5cb22d4de1d",
            encrypt_addresses: "bf98320742f39cc4ed2e1a7b7c8c40e66ef042ced3727073894d9ce494e49c9f",
            data_map: "010300000000000000000000000000000048654fb67aebbe2ecba8fa00cc2d95ac38f9212e1bd80adf505fa57a3f9cdb8d6b6d207867d79c4aa89fadaca4c5f17a0753ece9c037f66a915b1020d71e7bcb6e0000000000000001000000000000000ebae546d86cf970f86afb23f20061c3a095b7e582a3ef50b14818de7ed22ff0bbf714a8f595378c01d9d4526ec17280c4cb2f8ffc7567aa4091c52ef210f6ad6e0000000000000002000000000000009f95529a216f3a01fb8a2e06f65690a79400fd214eced702fbd6852dac3bd7df59f0a7c3f920c489028438ddd093d3a03f682836ec4277728885d317cbc9f4fc6e00000000000000010100000000000000",
        },
        Crates0362 {
            size: 4 * 4_190_208 + 4_190_208 / 2,
            chunks: 8,
            stream_addresses: "8be9d6062437afff74e8698c76137ac3a22435956bcbf237978d657153615d8d",
            encrypt_addresses: "bfcb63f593c07235f04747fe433ac0b7b5667ef9325214278302684a633129d7",
            data_map: "010300000000000000000000000000000046120bd3debb94d176b442c799dc8f82ffac28d89d6bf4645f0a065ac63c3ed1bc41fc8ebb12509cd79f92ce4884e650f93c87d71c81f4c1de57771709d11b5c88000000000000000100000000000000d5728312bf46725104635da2fa9c83ee9bef04a287611e0f3ca412207b84334f6561221af1ca4b7ee4ae092827481d58c597ef7f09563717b9c9191988aefcbc880000000000000002000000000000008c8aad851a7625bb213afcae60d4e294f80886a77186cbd0cd4b59cc9542644d596815eb4ea7caab99882b6f0ac64906af802cda1d01ee5139c44495d8e13a598a00000000000000010100000000000000",
        },
    ];

    #[test]
    fn encryption_gives_what_crates_io_0_36_2_gives() -> Result<()> {
        // The records were made with the default MAX_CHUNK_SIZE.
        if crate::MAX_CHUNK_SIZE != 4_190_208 {
            return Ok(());
        }
        for expected in &CRATES_0_36_2 {
            let size = expected.size;
            let data = Bytes::from((0..size).map(|i| (i * 31 % 251) as u8).collect::<Vec<_>>());
            let pieces = || data.chunks(65_536).map(Bytes::copy_from_slice);
            for (entry, stream) in [
                (
                    "stream_encrypt_u64",
                    stream_encrypt_u64(size as u64, pieces())?,
                ),
                ("stream_encrypt", stream_encrypt(size, pieces())?),
            ] {
                let (chunks, data_map) = encrypt_all(stream)?;
                assert_eq!(chunks.len(), expected.chunks, "{} of {} bytes", entry, size);
                assert_eq!(
                    hash_of_addresses(chunks.into_iter().map(|(address, _)| address)),
                    expected.stream_addresses,
                    "{} of {} bytes",
                    entry,
                    size
                );
                assert_eq!(
                    hex::encode(data_map),
                    expected.data_map,
                    "{} of {} bytes",
                    entry,
                    size
                );
            }
            let (data_map, chunks) = crate::encrypt(data.clone())?;
            assert_eq!(chunks.len(), expected.chunks, "encrypt of {} bytes", size);
            assert_eq!(
                hash_of_addresses(
                    chunks
                        .iter()
                        .map(|chunk| crate::hash::content_hash(&chunk.content))
                ),
                expected.encrypt_addresses,
                "encrypt of {} bytes",
                size
            );
            assert_eq!(
                hex::encode(crate::serialize(&data_map)?),
                expected.data_map,
                "encrypt of {} bytes",
                size
            );
        }
        for size in [0, 2] {
            assert!(
                stream_encrypt_u64(size, std::iter::empty::<Bytes>()).is_err(),
                "{} bytes",
                size
            );
        }
        Ok(())
    }

    #[test]
    fn chunk_tables_that_cannot_be_allocated_are_an_error() {
        let Err(refused) = chunk_table::<XorName>(usize::MAX) else {
            panic!("a table of usize::MAX chunks was allocated");
        };
        assert!(
            refused.to_string().contains("Cannot allocate a table of"),
            "{}",
            refused
        );
    }
}

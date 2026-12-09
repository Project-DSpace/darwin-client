//! A records body: the pieces of a file that a client encrypted on its own
//! device, sent as one body so that an upload stores them while the file, its
//! data map and the salt of its envelope stay on that device
//! ([`Client::file_upload_encrypted_with_payer`](crate::data::Client::file_upload_encrypted_with_payer)).
//!
//! The body is the pieces one after another, each a 4-byte big-endian length
//! followed by that many bytes of the piece. A piece is 1 to
//! [`MAX_CHUNK_SIZE`](ant_protocol::MAX_CHUNK_SIZE) bytes. Each piece is
//! stored at its own address, the BLAKE3 hash of its bytes, so no piece can be
//! stored under the address of another; a piece given twice is stored once.
//!
//! No piece may be exactly a data map: the bytes
//! [`ant_listings::encode_data_map`] gives for one, which is the record a
//! readable upload stores as its data map. Stored, it would let anyone with
//! its address read the file, so the reader and the writer both refuse it.
//! The child data maps that self-encryption makes for a large file are
//! encrypted, and are ordinary pieces.

use crate::client_engine::files::decode_canonical_map;
use crate::data::error::{Error, Result};
use std::io::{ErrorKind, Read, Write};

/// The bytes of the length before each piece: a big-endian `u32`.
const LENGTH_BYTES: usize = 4;

/// Write `pieces` to `writer` as a records body, in the order given.
///
/// # Errors
///
/// Returns `Error::InvalidData` for a piece that is empty, longer than
/// [`MAX_CHUNK_SIZE`](ant_protocol::MAX_CHUNK_SIZE), or exactly a data map,
/// before that piece is written, and `Error::Io` if writing fails.
pub fn write_records_body<W: Write, P: AsRef<[u8]>>(
    mut writer: W,
    pieces: impl IntoIterator<Item = P>,
) -> Result<()> {
    for (index, piece) in pieces.into_iter().enumerate() {
        let piece = piece.as_ref();
        let number = index + 1;
        check_length(number, piece.len())?;
        check_not_data_map(number, piece)?;
        let length = u32::try_from(piece.len()).map_err(|_| wrong_length(number, piece.len()))?;
        writer.write_all(&length.to_be_bytes())?;
        writer.write_all(piece)?;
    }
    writer.flush()?;
    Ok(())
}

/// Read the records body from `reader`, giving each piece to `piece` in the
/// body's order. One piece is held at a time, so the memory used stays within
/// one piece however long the body is.
///
/// # Errors
///
/// Returns `Error::InvalidData`, naming the piece, when the body holds no
/// pieces, ends inside a length or a piece, gives a piece a length of 0 or
/// over [`MAX_CHUNK_SIZE`](ant_protocol::MAX_CHUNK_SIZE), or holds a piece
/// that is exactly a data map. No piece after a refused one is read. Errors
/// from reading and from `piece` are returned as they are.
///
/// Only a native upload reads a body; the browser build only writes one
/// ([`crate::browser::records_part`]).
#[cfg_attr(not(feature = "native"), allow(dead_code))]
pub(crate) fn read_records_body<R: Read>(
    mut reader: R,
    mut piece: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut bytes = Vec::new();
    let mut count = 0;
    loop {
        let mut length = [0u8; LENGTH_BYTES];
        let read = read_up_to(&mut reader, &mut length)?;
        if read == 0 {
            break;
        }
        let number = count + 1;
        if read < LENGTH_BYTES {
            return Err(malformed(format!(
                "it ends inside the length of piece {number} ({read} of {LENGTH_BYTES} bytes)"
            )));
        }
        let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
        // Checked before the piece is read, so a length never sets how much
        // memory is used.
        check_length(number, length)?;
        bytes.resize(length, 0);
        if let Err(e) = reader.read_exact(&mut bytes) {
            return Err(match e.kind() {
                ErrorKind::UnexpectedEof => malformed(format!(
                    "it ends inside piece {number}, which its length gives as {length} bytes"
                )),
                _ => Error::Io(e),
            });
        }
        check_not_data_map(number, &bytes)?;
        piece(&bytes)?;
        count = number;
    }
    if count == 0 {
        return Err(malformed("it holds no pieces".to_string()));
    }
    Ok(())
}

/// Whether `bytes` are exactly a data map: the bytes
/// [`ant_listings::encode_data_map`] gives for one
/// ([`decode_canonical_map`]). A piece that only holds a data map among other
/// bytes is not one, and an encrypted piece never decodes as one.
pub(crate) fn is_data_map(bytes: &[u8]) -> bool {
    decode_canonical_map(bytes).is_ok()
}

/// Read into `buffer` until it is full or the reader ends, returning how many
/// bytes were read.
fn read_up_to<R: Read>(reader: &mut R, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut read = 0;
    while read < buffer.len() {
        match reader.read(&mut buffer[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(read)
}

/// Refuse piece `number` (from 1) unless its `length` is 1 to
/// [`MAX_CHUNK_SIZE`](ant_protocol::MAX_CHUNK_SIZE) bytes. The browser build
/// checks the length of each piece a page gives before it copies that piece
/// into WASM memory ([`crate::browser::records_part`]).
pub(crate) fn check_length(number: usize, length: usize) -> Result<()> {
    if length == 0 || length > ant_protocol::MAX_CHUNK_SIZE {
        return Err(wrong_length(number, length));
    }
    Ok(())
}

fn check_not_data_map(number: usize, piece: &[u8]) -> Result<()> {
    if is_data_map(piece) {
        return Err(Error::InvalidData(format!(
            "piece {number} of the records body is exactly a data map, which would let anyone \
             with its address read the file: nothing is stored. Keep the data map on the \
             device and send only the encrypted pieces"
        )));
    }
    Ok(())
}

fn wrong_length(number: usize, length: usize) -> Error {
    malformed(format!(
        "piece {number} is {length} bytes; a piece is 1 to {} bytes",
        ant_protocol::MAX_CHUNK_SIZE
    ))
}

fn malformed(reason: String) -> Error {
    Error::InvalidData(format!("the records body is malformed: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    /// The pieces `body` holds, read whole.
    fn read(body: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut pieces = Vec::new();
        read_records_body(body, |piece| {
            pieces.push(piece.to_vec());
            Ok(())
        })?;
        Ok(pieces)
    }

    /// `pieces` as a body, each after its length, with no checks.
    fn raw(pieces: &[&[u8]]) -> Vec<u8> {
        pieces
            .iter()
            .flat_map(|piece| {
                let length = u32::try_from(piece.len()).unwrap().to_be_bytes();
                length.into_iter().chain(piece.iter().copied())
            })
            .collect()
    }

    fn message(result: Result<impl std::fmt::Debug>) -> String {
        match result {
            Err(Error::InvalidData(message)) => message,
            other => panic!("expected InvalidData, got {other:?}"),
        }
    }

    /// Content that self-encryption splits into four chunks, so its data map
    /// is shrunk into an encrypted child map.
    fn large_content() -> Bytes {
        Bytes::from(
            (0..3 * self_encryption::MAX_CHUNK_SIZE + 1)
                .map(|i| (i % 251) as u8 ^ (i / 4093) as u8)
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn a_body_reads_back_as_the_pieces_written_in_order() {
        let pieces: Vec<Vec<u8>> = vec![vec![1], vec![2; 300], vec![3; 70_000], vec![1]];
        let mut body = Vec::new();
        write_records_body(&mut body, &pieces).unwrap();
        assert_eq!(body, raw(&[&[1], &[2; 300], &[3; 70_000], &[1]]));
        assert_eq!(&body[..4], &[0, 0, 0, 1], "a big-endian length first");
        assert_eq!(read(&body).unwrap(), pieces);
    }

    #[test]
    fn a_piece_is_1_to_max_chunk_size_bytes() {
        let largest = vec![7u8; ant_protocol::MAX_CHUNK_SIZE];
        let body = raw(&[&[9], &largest[..]]);
        assert_eq!(read(&body).unwrap(), vec![vec![9], largest]);

        let empty = message(read(&raw(&[&[9], &[]])));
        assert!(empty.contains("piece 2 is 0 bytes"), "{empty}");
        // A length over the limit is refused before its bytes are read: the
        // body here holds none of them.
        let over = ant_protocol::MAX_CHUNK_SIZE + 1;
        let mut body = raw(&[&[9]]);
        body.extend_from_slice(&u32::try_from(over).unwrap().to_be_bytes());
        let refused = message(read(&body));
        assert!(
            refused.contains(&format!("piece 2 is {over} bytes")),
            "{refused}"
        );
        let mut body = raw(&[]);
        body.extend_from_slice(&u32::MAX.to_be_bytes());
        let refused = message(read(&body));
        assert!(
            refused.contains(&format!("piece 1 is {} bytes", u32::MAX)),
            "{refused}"
        );

        // The writer refuses what the reader refuses.
        let mut out = Vec::new();
        assert!(write_records_body(&mut out, [Vec::<u8>::new()]).is_err());
        assert!(write_records_body(&mut out, [vec![0u8; over]]).is_err());
        assert!(out.is_empty(), "nothing of a refused piece is written");
    }

    #[test]
    fn each_malformed_body_is_refused() {
        let no_pieces = message(read(&[]));
        assert!(no_pieces.contains("it holds no pieces"), "{no_pieces}");

        let mut body = raw(&[&[5; 10]]);
        body.extend_from_slice(&[0, 0]);
        let short_length = message(read(&body));
        assert!(
            short_length.contains("inside the length of piece 2 (2 of 4 bytes)"),
            "{short_length}"
        );

        let mut body = raw(&[&[5; 10]]);
        body.truncate(body.len() - 1);
        let short_piece = message(read(&body));
        assert!(
            short_piece.contains("inside piece 1, which its length gives as 10 bytes"),
            "{short_piece}"
        );
        for refused in [no_pieces, short_length, short_piece] {
            assert!(refused.starts_with("the records body is malformed: "));
        }
    }

    #[test]
    fn a_piece_that_is_exactly_a_data_map_is_refused() {
        let (map, chunks) = self_encryption::encrypt(Bytes::from(vec![4u8; 5_000])).unwrap();
        let map_bytes = ant_listings::encode_data_map(&map).unwrap();
        // The record a readable upload stores as its data map.
        let (_, record) = crate::client_engine::files::public_map_record(&map).unwrap();
        assert_eq!(&record[..], map_bytes.as_slice());
        assert!(is_data_map(&map_bytes));

        let first = chunks[0].content.to_vec();
        let body = raw(&[&first[..], &map_bytes[..], &chunks[1].content[..]]);
        let mut handed = Vec::new();
        let refused = message(read_records_body(body.as_slice(), |piece| {
            handed.push(piece.to_vec());
            Ok(())
        }));
        assert!(refused.contains("piece 2"), "{refused}");
        assert!(refused.contains("exactly a data map"), "{refused}");
        assert_eq!(handed, vec![first], "no piece from the refused one on");

        let mut out = Vec::new();
        let written = message(write_records_body(&mut out, [&map_bytes]));
        assert!(written.contains("exactly a data map"), "{written}");

        // A shrunk data map, the root map of a large file, is refused too.
        let (child, _) = self_encryption::encrypt(large_content()).unwrap();
        assert!(child.is_child());
        assert!(is_data_map(&ant_listings::encode_data_map(&child).unwrap()));

        // Strict: only exactly a data map. With a byte after it, or as other
        // valid msgpack of the same map, it is not one.
        let mut longer = map_bytes.clone();
        longer.push(0);
        assert!(!is_data_map(&longer));
        assert!(read(&raw(&[&longer[..]])).is_ok());
        assert!(!is_data_map(&map_bytes[..map_bytes.len() - 1]));
        let named = rmp_serde::to_vec_named(&map).unwrap();
        assert_ne!(named, map_bytes);
        assert!(!is_data_map(&named));
        assert!(read(&raw(&[&named[..]])).is_ok());
    }

    #[test]
    fn encrypted_pieces_and_encrypted_child_maps_are_accepted() {
        let (map, chunks) = self_encryption::encrypt(large_content()).unwrap();
        assert!(map.is_child(), "the data map is shrunk into a child map");
        let child_map_pieces = map
            .infos()
            .iter()
            .map(|info| info.dst_hash.0)
            .collect::<Vec<_>>();
        let pieces = chunks
            .iter()
            .map(|chunk| chunk.content.to_vec())
            .collect::<Vec<_>>();
        let child_pieces = pieces
            .iter()
            .filter(|piece| child_map_pieces.contains(&ant_protocol::compute_address(piece)))
            .count();
        assert_eq!(
            child_pieces,
            child_map_pieces.len(),
            "the encrypted child map's pieces are among the pieces"
        );
        assert!(pieces.iter().all(|piece| !is_data_map(piece)));
        let mut body = Vec::new();
        write_records_body(&mut body, &pieces).unwrap();
        assert_eq!(read(&body).unwrap(), pieces);
    }

    #[test]
    fn an_error_from_the_reader_or_the_receiver_is_returned_as_it_is() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk gone"))
            }
        }
        assert!(matches!(
            read_records_body(Failing, |_| Ok(())),
            Err(Error::Io(e)) if e.to_string() == "disk gone"
        ));
        let body = raw(&[&[1; 8]]);
        let stopped = read_records_body(body.as_slice(), |_| Err(Error::Storage("full".into())));
        assert!(matches!(stopped, Err(Error::Storage(reason)) if reason == "full"));
    }
}

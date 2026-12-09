# Vendored from crates.io (self_encryption 0.36.2, sha256 6a6c9e93...; upstream commit 656f96a, as its .cargo_vcs_info.json names it;
# MIT OR Apache-2.0, https://github.com/WithAutonomi/self_encryption as its manifest names it).
# The copy leaves out the crate's .github/, img/ and scripts/, its Python package
# (self_encryption/, setup.py, pyproject.toml, tests/*.py), Cargo.toml.orig and its editor and
# agent settings (.gitignore, CLAUDE.md, codeowners, deny.toml, release-plz.toml), none of which
# its build or its tests read. benches/lib.rs stays: the manifest names it, and `cargo fmt --all`
# refuses a target whose file is missing.
# The one change from upstream: the file size of the stream encryptor is a u64, so that a target
# whose usize has 32 bits (wasm32, the browser core) encrypts a file of 4 GiB or more. Upstream's
# stream_encrypt takes the size as a usize, and the chunk layout computes in usize; its
# downloads (DataMapIndex) already use u64. For every size both entries take, the encrypted
# chunks and the DataMap are upstream's, byte for byte.
# - src/utils.rs: the chunk layout (get_num_chunks_u64, get_chunk_size_u64,
#   get_start_end_positions_u64) is upstream's arithmetic with file sizes, chunk counts, chunk
#   sizes and positions as u64; a chunk's index stays a usize. Upstream's usize functions
#   (get_num_chunks, get_chunk_size, get_start_end_positions, get_start_position and the
#   _with_variable_max forms), which encrypt and decrypt_range use, are now conversions of it.
#   New tests check it against a copy of upstream's usize layout at each boundary and for many
#   sizes, and check the layout of files of 2^32 - 1, 2^32, 2^32 + 4096, 5 GiB and 2^40 bytes.
# - src/stream_encrypt.rs: EncryptionStream holds the size as a u64. stream_encrypt_u64(u64, ..)
#   is new and public; stream_encrypt(usize, ..) keeps its signature and calls it. A size whose
#   chunk count does not fit usize, or whose chunk tables cannot be allocated (try_reserve_exact),
#   is an error, not an abort. New tests: stream_encrypt_u64, stream_encrypt and encrypt give
#   the chunk addresses and DataMap that unpatched crates.io 0.36.2 gives for four sizes, from 3
#   bytes to five chunks (recorded from a run of the crates.io crate), and a table that cannot be
#   allocated is an error.
# - src/lib.rs: exports stream_encrypt_u64.
# Drop this copy once an upstream release takes the stream encryptor's size as a u64.

The copy's git objects. The Build workflow compares them with these on every
run, so a change to the copy is a change to this file too. The three patched
files are recorded one by one; the rest of the copy (every other file but this
one) is recorded as the sha256 of its `git ls-tree -r` lines. The rest is
crates.io 0.36.2's files unchanged, less what the copy leaves out (above):

- src/lib.rs blob: 8a34e0df1ef95237f7fde28e3eb2994ca1153936
- src/stream_encrypt.rs blob: 59d3d8d4413695f093bd2ad8e81d98094feaa11e
- src/utils.rs blob: d8fcf5795e8a8b8cabe7529cac1fcf9125322385
- rest sha256: 912b1824ea301ecc774f44f0dd4d9cb46dbc5906c64722832bb5d92fced44c67

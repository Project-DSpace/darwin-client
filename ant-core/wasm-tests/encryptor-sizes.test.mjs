import assert from "node:assert/strict";
import test from "node:test";
import { setImmediate as nextTurn } from "node:timers/promises";
import { BrowserFileEncryptor } from "./pkg/ant_core.js";

// self_encryption's MAX_CHUNK_SIZE: the encryptor reads a file in pieces of
// this many bytes, and the last piece holds the rest.
const CHUNK = 4_190_208;
const FOUR_GIB = 2 ** 32;
// The cases that read gigabytes run only when this variable is 1.
const LARGE = process.env.ANT_WASM_LARGE_FILE_TESTS === "1";
const LARGE_SKIP = !LARGE && "reads 4 GiB: set ANT_WASM_LARGE_FILE_TESTS=1 to run it";

const noRead = () => {
  throw new Error("the encryptor read the file");
};

test("a file size that is not a nonnegative safe integer is refused, and the refusal names it", () => {
  for (const size of [-1, -0.5, 1.5, NaN, Infinity, -Infinity, 2 ** 53, 2 ** 64]) {
    assert.throws(
      () => new BrowserFileEncryptor(size, noRead),
      /^file size must be a nonnegative safe integer$/,
      String(size),
    );
  }
  assert.throws(() => new BrowserFileEncryptor(2, noRead), /requires at least 3 bytes/);
});

test("a size whose chunk tables cannot be allocated is refused, and WASM still encrypts after it", () => {
  // 2^53 - 1 bytes are 2,149,582,851 chunks: more table than a 32-bit WASM
  // memory holds.
  assert.throws(
    () => new BrowserFileEncryptor(Number.MAX_SAFE_INTEGER, noRead),
    /Cannot allocate a table of 2149582851 chunks/,
  );
  const content = new Uint8Array(1000).fill(7);
  const encryptor = new BrowserFileEncryptor(content.length, (offset, length) =>
    content.slice(offset, offset + length),
  );
  while (encryptor.nextRecord() !== undefined);
  assert.equal(encryptor.finish("after.bin", "").size, content.length);
  encryptor.free();
});

test("a size of 4 GiB and more is taken whole, not modulo 2^32, and not limited to 1 GB", () => {
  // Taken whole, each size gives a first record from three reads of a whole
  // chunk each. Two sizes find a size taken modulo 2^32: 2^32 + 4096 bytes
  // taken as 4096 would be one read of 4096 bytes, and 2^32 + 2 bytes taken as
  // 2 would be refused as under 3 bytes. 5 GiB modulo 2^32 is 1 GiB, which
  // gives the same reads, so that size finds only a limit under 5 GiB.
  for (const size of [1_000_000_001, FOUR_GIB + 2, FOUR_GIB + 4096, 5 * 2 ** 30]) {
    const reads = [];
    const encryptor = new BrowserFileEncryptor(size, (offset, length) => {
      reads.push([offset, length]);
      return new Uint8Array(length);
    });
    assert.notEqual(encryptor.nextRecord(), undefined, String(size));
    encryptor.free();
    assert.deepEqual(reads, [[0, CHUNK], [CHUNK, CHUNK], [2 * CHUNK, CHUNK]], String(size));
  }
});

test("a file of 2^32 + 4096 bytes is read to its last byte and staged at that size", { skip: LARGE_SKIP }, async () => {
  const size = FOUR_GIB + 4096;
  let given = 0;
  let last;
  const encryptor = new BrowserFileEncryptor(size, (offset, length) => {
    assert.equal(offset, given, "the reads follow one another");
    given += length;
    last = [offset, length];
    const piece = new Uint8Array(length);
    // The offset in each piece, so no two pieces are the same.
    new DataView(piece.buffer).setFloat64(0, offset);
    return piece;
  });
  let records = 0;
  while (encryptor.nextRecord() !== undefined) {
    records += 1;
    // Each record lets the event loop run, so setup-wasm.mjs's watchdog sees
    // no stall during the minutes this takes.
    await nextTurn();
  }
  const staged = encryptor.finish("large.bin", "");
  encryptor.free();

  assert.equal(given, size);
  // The last read is the rest of the file after 1025 whole chunks: its
  // bytes run past 2^32 to the file's last byte.
  assert.deepEqual(last, [1025 * CHUNK, size - 1025 * CHUNK]);
  assert(last[0] + last[1] > FOUR_GIB);
  assert.equal(typeof staged.size, "number");
  assert.equal(staged.size, size);
  assert.equal(staged.records.length, records);
  assert.equal(staged.chunks.length, 1026);
  assert.equal(staged.chunks.reduce((sum, chunk) => sum + chunk.src_size, 0), size);
});

import assert from "node:assert/strict";
import test from "node:test";
import {
  BrowserFileEncryptor,
  contentAddress,
  decryptPublicFile,
  encryptPublicFile,
  recordDataMap,
  recordsPart,
  revealRecord,
  saltedHash,
} from "./pkg/ant_core.js";

// The listings format's golden values, as ant-core's envelope tests pin them:
// a data map's canonical bytes, its salted hash with 32 bytes of 0x03, and the
// private envelope (content type text/plain, name notes.txt) holding that hash.
const DATA_MAP = "9301939400dc00201111111111111111111111111111111111111111111111111111111111111111dc00202121212121212121212121212121212121212121212121212121212121212121cd0fa09401dc00201212121212121212121212121212121212121212121212121212121212121212dc00202222222222222222222222222222222222222222222222222222222222222222cd0fa09402dc00201313131313131313131313131313131313131313131313131313131313131313dc00202323232323232323232323232323232323232323232323232323232323232323cd0f9fc0";
const SALTED_HASH = "2ab61dabaca72a3eaf12dfc1061b0f3309a612f21019e0e62db97bedc8171ed8";
const PRIVATE_ENVELOPE = "00414e544c495354025f0a746578742f706c61696e096e6f7465732e7478742ab61dabaca72a3eaf12dfc1061b0f3309a612f21019e0e62db97bedc8171ed8";
const PRIVATE_ADDRESS = "1caad8d4d502ecdbe32032fd674b6092b83c9b6caa2c0e43fa93c82d81826191";
const SALT = new Uint8Array(32).fill(3);

const toHex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
const fromHex = text => Uint8Array.from(text.match(/../g) ?? [], pair => parseInt(pair, 16));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
// postcard's length prefix: seven bits a byte, low bits first.
const varint = value => {
  const out = [];
  while (value >= 0x80) {
    out.push((value & 0x7f) | 0x80);
    value >>>= 7;
  }
  out.push(value);
  return toHex(out);
};

// An envelope's payment record before its reveal, as the hex text of
// EnvelopeProof::to_hex: the version byte 01, then postcard's encoding of the
// envelope's 32-byte address, the envelope with its length, a 32-byte
// transaction hash, the quote with its length, and 00 00 for no data map and
// no salt. Revealing a record and reading its data map never read the quote,
// so a one-byte stand-in serves.
const unrevealedRecord = envelope =>
  `01${contentAddress(fromHex(envelope))}${varint(envelope.length / 2)}${envelope}${"5a".repeat(32)}01c00000`;
// The same record revealed: 01 and the data map with its length, then 01 and
// the 32-byte salt, in place of the two 00 bytes.
const revealedRecord = (envelope, dataMap, salt) =>
  `${unrevealedRecord(envelope).slice(0, -4)}01${varint(dataMap.length / 2)}${dataMap}01${toHex(salt)}`;

test("saltedHash and revealRecord give the listings format's golden bytes", () => {
  assert.equal(saltedHash(SALT, fromHex(DATA_MAP)), SALTED_HASH);
  assert.equal(saltedHash(SALT, fromHex(DATA_MAP)), contentAddress(concat(SALT, fromHex(DATA_MAP))));
  assert.equal(contentAddress(fromHex(PRIVATE_ENVELOPE)), PRIVATE_ADDRESS);

  const unrevealed = unrevealedRecord(PRIVATE_ENVELOPE);
  assert.throws(() => recordDataMap(unrevealed), /doesn't reveal its data map/);
  const revealed = revealRecord(unrevealed, fromHex(DATA_MAP), SALT);
  assert.equal(revealed, revealedRecord(PRIVATE_ENVELOPE, DATA_MAP, SALT));
  assert.deepEqual(recordDataMap(revealed), fromHex(DATA_MAP));
  // Revealing a revealed record again gives the same record.
  assert.equal(revealRecord(revealed, fromHex(DATA_MAP), SALT), revealed);

  assert.throws(() => revealRecord(unrevealed, fromHex(DATA_MAP), new Uint8Array(32).fill(4)), /do not match/);
  assert.throws(() => revealRecord(unrevealed, fromHex(DATA_MAP), SALT.subarray(1)), /salt must be 32 bytes, not 31/);
  assert.throws(() => revealRecord("not a record", fromHex(DATA_MAP), SALT), /envelope record/);
  assert.throws(() => saltedHash(SALT.subarray(1), fromHex(DATA_MAP)), /salt must be 32 bytes, not 31/);
  assert.throws(() => saltedHash(SALT, concat(fromHex(DATA_MAP), new Uint8Array([0]))), /DataMap serialization failed/);
});

const FIXTURE = new TextEncoder().encode("browser whole-file fixture\n".repeat(160));

// Every record BrowserFileEncryptor gives for `content`, in order.
const encryptedRecords = content => {
  const encryptor = new BrowserFileEncryptor(content.length, (offset, length) => content.slice(offset, offset + length));
  const records = [];
  for (let record = encryptor.nextRecord(); record !== undefined; record = encryptor.nextRecord()) {
    records.push(record);
  }
  encryptor.free();
  return records;
};

test("a private file encrypted on the device keeps its last record as its data map", () => {
  const content = FIXTURE;
  const records = encryptedRecords(content);
  // The last record is the public data-map record: a private upload keeps its
  // content as the data map and sends only the pieces before it.
  const dataMap = records.at(-1).content;
  const pieces = records.slice(0, -1);
  assert.deepEqual(dataMap, encryptPublicFile(content).records.at(-1).content);
  assert.throws(() => saltedHash(SALT, pieces[0].content), /DataMap serialization failed/);

  const hash = saltedHash(SALT, dataMap);
  assert.match(hash, /^[0-9a-f]{64}$/);
  assert.equal(hash, contentAddress(concat(SALT, dataMap)));

  // The private envelope a gateway builds from that hash with every payment
  // field shown, out of the index and without metadata: the magic, version 2,
  // flags 0x5f, two empty fields, then the hash.
  const envelope = `00414e544c495354025f0000${hash}`;
  const revealed = revealRecord(unrevealedRecord(envelope), dataMap, SALT);
  assert.equal(revealed, revealedRecord(envelope, toHex(dataMap), SALT));
  const opened = recordDataMap(revealed);
  assert.deepEqual(opened, dataMap);
  assert.deepEqual(decryptPublicFile(opened, pieces.map(piece => piece.content)), content);
});

// A records body built here, not by the core: for each piece, its length as 4
// big-endian bytes, then its bytes.
const recordsBody = pieces =>
  concat(
    ...pieces.flatMap(piece => {
      const length = new Uint8Array(4);
      new DataView(length.buffer).setUint32(0, piece.length, false);
      return [length, piece];
    }),
  );

test("recordsPart writes the records body of the pieces a private upload sends", () => {
  const records = encryptedRecords(FIXTURE).map(record => record.content);
  const dataMap = records.at(-1);
  const pieces = records.slice(0, -1);
  assert.equal(pieces.length, 3);

  const body = recordsPart(pieces);
  assert.ok(body instanceof Uint8Array);
  assert.deepEqual(body, recordsBody(pieces));
  // A body written in parts: the parts joined in order are the whole body.
  assert.deepEqual(concat(recordsPart(pieces.slice(0, 1)), recordsPart(pieces.slice(1))), body);
  const none = recordsPart([]);
  assert.ok(none instanceof Uint8Array);
  assert.equal(none.length, 0);

  // The last record, the public data-map record, is refused alone and after
  // valid pieces; the error names the piece by its number in the call.
  assert.throws(() => recordsPart([dataMap]), /piece 1 of the records body is exactly a data map/);
  assert.throws(() => recordsPart([...pieces, dataMap]), /piece 4 of the records body is exactly a data map/);
  assert.throws(() => recordsPart([pieces[0], new Uint8Array(0)]), /piece 2 is 0 bytes; a piece is 1 to \d+ bytes/);
  assert.throws(
    () => recordsPart([new Uint8Array(4194305)]),
    /piece 1 is 4194305 bytes; a piece is 1 to 4194304 bytes/,
  );
  // A piece of 2 GiB is refused for its length before it is copied into WASM
  // memory, which cannot hold it, and WASM still writes a body after it.
  assert.throws(
    () => recordsPart([pieces[0], new Uint8Array(2 ** 31)]),
    /piece 2 is 2147483648 bytes; a piece is 1 to 4194304 bytes/,
  );
  // The pieces are treated one at a time, in order, as the native writer
  // treats them: the error names the first piece refused.
  assert.throws(
    () => recordsPart([dataMap, new Uint8Array(0)]),
    /piece 1 of the records body is exactly a data map/,
  );
  assert.throws(
    () => recordsPart([pieces[0], new Uint8Array(0), dataMap]),
    /piece 2 is 0 bytes; a piece is 1 to 4194304 bytes/,
  );
  assert.deepEqual(recordsPart(pieces), body);
});

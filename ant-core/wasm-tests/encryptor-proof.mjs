// The browser half of a check that BrowserFileEncryptor gives the output
// native encryption gives, for a file of any size. It encrypts the first
// <size> bytes of <file> with the BrowserFileEncryptor of the package in
// <pkg dir>, reading the file at the offsets and lengths the encryptor asks
// for, as a worker reads a File, and prints one line: PROOF and a JSON object
// with the size, the number of encrypted pieces (the records before the last),
// the BLAKE3 hash of their addresses in order, the data map's bytes in hex
// (the last record's content, which a private upload keeps), the size
// finish() reports, the time taken and the peak memory.
//
// The native half is ant-core's ignored test encryptor_proof_native_half; the
// same size, pieces, addresses and data map on both lines are the same output.
// It is not a *.test.mjs file, so the browser-binding tests do not run it.
//
//   node wasm-tests/encryptor-proof.mjs <pkg dir> <file> <size>
import { closeSync, openSync, readSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [pkgArg, path, sizeArg] = process.argv.slice(2);
if (!pkgArg || !path || !sizeArg) {
  console.error("usage: node encryptor-proof.mjs <pkg dir> <file> <size>");
  process.exit(2);
}
const size = Number(sizeArg);
const pkg = resolve(pkgArg);
const core = await import(pathToFileURL(`${pkg}/ant_core.js`).href);
const exports = await core.default({ module_or_path: await readFile(`${pkg}/ant_core_bg.wasm`) });

const fd = openSync(path, "r");
const read = (offset, length) => {
  const piece = new Uint8Array(length);
  let done = 0;
  while (done < length) {
    const n = readSync(fd, piece, done, length - done, offset + done);
    if (n === 0) break;
    done += n;
  }
  return done === length ? piece : piece.subarray(0, done);
};

const fromHex = (text) => Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
const toHex = (bytes) => Buffer.from(bytes).toString("hex");

const started = performance.now();
let peakWasm = exports.memory.buffer.byteLength;
const encryptor = new core.BrowserFileEncryptor(size, read);
const addresses = [];
let last;
for (let record = encryptor.nextRecord(); record !== undefined; record = encryptor.nextRecord()) {
  if (last !== undefined) addresses.push(fromHex(last.address));
  last = record;
  peakWasm = Math.max(peakWasm, exports.memory.buffer.byteLength);
}
const staged = encryptor.finish("proof.bin", "");
encryptor.free();
closeSync(fd);

const joined = new Uint8Array(addresses.length * 32);
addresses.forEach((address, index) => joined.set(address, index * 32));
const seconds = (performance.now() - started) / 1000;
console.log(
  `PROOF ${JSON.stringify({
    side: "browser",
    size,
    pieces: addresses.length,
    addresses: core.contentAddress(joined),
    data_map: toHex(last.content),
    seconds: Number(seconds.toFixed(1)),
    peak_rss_kib: process.resourceUsage().maxRSS,
    staged_size: staged.size,
    peak_wasm_bytes: peakWasm,
  })}`,
);

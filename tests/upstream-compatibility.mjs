#!/usr/bin/env node
/**
 * Two-way compatibility check against the official PrivateBin browser client.
 * Development only - the skill itself has no dependencies.
 *
 * Loads the real js/privatebin.js of an upstream ref into a headless DOM and
 * proves both implementations open each other's documents: upstream encrypts ->
 * scripts/privatebin.mjs decrypts, and the other way round. Upstream files are
 * cached per ref under tests/.cache/ (gitignored); nothing is uploaded.
 *
 *   npm --prefix tests ci             # once, installs jsdom
 *   node tests/upstream-compatibility.mjs    # or: PB_UPSTREAM_REF=1.7.9 node ...
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REF = '2.1.1';                       // newest upstream release we verify against
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function die(msg) {
  console.error(`\ncompatibility check aborted: ${msg}`);
  process.exit(1);
}


const argv = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : fallback;
};
const ref = arg('ref', process.env.PB_UPSTREAM_REF || DEFAULT_REF);
const cacheDir = path.join(HERE, '.cache', ref.replace(/[^\w.-]/g, '_'));

async function upstreamFile(name) {
  const target = path.join(cacheDir, name);
  try {
    const res = await fetch(`https://raw.githubusercontent.com/PrivateBin/PrivateBin/${ref}/js/${name}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    fs.writeFileSync(target, Buffer.from(await res.arrayBuffer()));
  } catch (e) {
    if (!fs.existsSync(target)) die(`could not download js/${name} at ${ref} (${e.message}) and no cached copy exists`);
    console.error(`note: reusing cached js/${name} (download failed: ${e.message})`);
  }
  return fs.readFileSync(target, 'utf8');
}

fs.mkdirSync(cacheDir, { recursive: true });
const clientVersion = JSON.parse(await upstreamFile('package.json')).version;
const major = Number(clientVersion.split('.')[0]);
const minor = Number(clientVersion.split('.')[1]);
// the 1.x client is a jQuery plugin and inflates with rawinflate instead of WASM zlib
const EXTRA = major < 2 ? ['jquery-3.7.1.js', 'rawinflate-0.3.js'] : [];
const sources = {};
for (const name of ['base-x-5.0.1.js', 'privatebin.js', ...EXTRA]) sources[name] = await upstreamFile(name);

console.log(`upstream PrivateBin client ${clientVersion} (ref ${ref})`);
for (const name of Object.keys(sources)) {
  console.log(`  ${name}  sha256 ${sha256(Buffer.from(sources[name])).slice(0, 16)}…`);
}


let JSDOM;
try {
  ({ JSDOM } = await import('jsdom'));
} catch {
  die('jsdom is not installed - run: npm --prefix tests ci');
}

const dom = new JSDOM('<!doctype html><html><body></body></html>', {
  url: 'https://privatebin.invalid/', runScripts: 'outside-only',
});
const { window } = dom;
globalThis.window = window;
globalThis.document = window.document;
// jsdom's WebCrypto is incomplete; Node's offers the same API a browser does
Object.defineProperty(window, 'crypto', { value: crypto.webcrypto, configurable: true });
// jsdom's atob/btoa reject the binary strings the client feeds them
const atob = (s) => Buffer.from(s, 'base64').toString('binary');
const btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = atob;
globalThis.btoa = btoa;
const define = (name, value) => {
  try { Object.defineProperty(window, name, { value, configurable: true }); } catch { window[name] = value; }
};
define('atob', atob);
define('btoa', btoa);
// replaces upstream's WASM deflate; the client reads `.buffer`, so it needs an
// exactly sized ArrayBuffer rather than a pooled Node buffer
const exact = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const zlibShim = Promise.resolve({
  deflate: (bytes) => ({ buffer: exact(zlib.deflateRawSync(Buffer.from(bytes))) }),
  inflate: (bytes) => ({ buffer: exact(zlib.inflateRawSync(Buffer.from(bytes))) }),
});
globalThis.zlib = zlibShim;
define('zlib', zlibShim);
// Controller.init references the viewer modules, which never start here
define('DOMPurify', { sanitize: (x) => x, addHook: () => {} });
// base-x is UMD and hangs its export off `this`, unreliable under eval
define('baseX', createRequire(import.meta.url)(path.join(cacheDir, 'base-x-5.0.1.js')).baseX);

for (const name of EXTRA.concat('privatebin.js')) window.eval(sources[name]);
const PrivateBin = window.PrivateBin || window.jQuery?.PrivateBin;   // 2.x on window, 1.x on jQuery
const { CryptTool, Controller } = PrivateBin || {};
if (!CryptTool || !Controller) {
  die(`upstream privatebin.js (${clientVersion}) no longer exposes CryptTool/Controller - restructured, update this harness`);
}
// Alert writes into template elements that do not exist here and would mask real failures
for (const method of ['showError', 'showWarning', 'showStatus', 'showLoading', 'hideLoading', 'hideMessages', 'alert']) {
  if (typeof PrivateBin.Alert?.[method] === 'function') PrivateBin.Alert[method] = () => {};
}
(Controller.initZlib || Controller.initZ).call(Controller);   // 2.x: initZlib, 1.x: initZ


const { decrypt: oursDecrypt, encrypt: oursEncrypt } = await import(
  new URL('../scripts/privatebin.mjs', import.meta.url).href
);
const vectors = JSON.parse(fs.readFileSync(new URL('../assets/vectors.json', import.meta.url), 'utf8')).vectors;
const TEXT = '# Compatibility\n\nShared by **both** implementations — äöü 钥匙 🙂\n';
const FORMATS = ['plaintext', 'markdown', 'syntaxhighlighting'];
// pre-2.0 clients derive the key from passwords truncated to one byte per character
const NON_ASCII_OK = major >= 2;
const PASSWORDS = ['', NON_ASCII_OK ? 'sekret 密码 🔑' : 'sekret-password'].filter((p, i, a) => a.indexOf(p) === i);

// to and from the client's realm, the way the wire does it
const toClient = (value) => window.JSON.parse(window.JSON.stringify(value));
const toOurs = (value) => JSON.parse(JSON.stringify(value));
// upstream returns the payload as a string, ours already parses it
const pasteOf = (value) => {
  if (value && typeof value === 'object') return value.paste ?? '';
  try { return JSON.parse(value).paste ?? ''; } catch { return String(value ?? ''); }
};

let failed = 0, skipped = 0;
const check = async (name, fn) => {
  try {
    await fn();
    console.log(`ok    ${name}`);
  } catch (e) {
    console.error(`FAIL  ${name}: ${e.message}`);
    failed++;
  }
};
const skip = (name, why) => { console.log(`skip  ${name} (${why})`); skipped++; };
const sameAs = (got, want, who) => {
  if (got !== want) throw new Error(`${who} returned ${JSON.stringify(String(got).slice(0, 60))}`);
};
// upstream logs expected decryption failures itself
const quiet = async (fn) => {
  const error = console.error;
  console.error = () => {};
  try { return await fn(); } finally { console.error = error; }
};

console.log('\nofficial upstream ciphertexts (assets/vectors.json):');
for (const [i, v] of vectors.entries()) {
  const label = `vector ${i + 1}, ${v.password ? 'with' : 'without'} password`;
  let fromUpstream;
  if (!NON_ASCII_OK && !/^[\x00-\x7f]*$/.test(v.password)) {
    skip(`${label} - upstream decrypts`, 'made by a 2.x client, pre-2.0 hashes non-ASCII passwords differently');
    await check(`${label} - ours decrypts it anyway`, async () => {
      const ours = oursDecrypt(v.ct, v.adata, Buffer.from(v.key, 'base64'), v.password).paste;
      if (!ours || ours.length < 20) throw new Error('no usable output');
    });
    continue;
  }
  await check(`${label} - upstream decrypts`, async () => {
    fromUpstream = pasteOf(await quiet(() => CryptTool.decipher(toClient(atob(v.key)), v.password, toClient([v.ct, v.adata]))));
    if (fromUpstream.length < 20) throw new Error(`no usable output (${JSON.stringify(fromUpstream.slice(0, 40))})`);
  });
  await check(`${label} - ours returns the same text`, async () => {
    if (fromUpstream === undefined) throw new Error('skipped, upstream could not decrypt either');
    sameAs(oursDecrypt(v.ct, v.adata, Buffer.from(v.key, 'base64'), v.password).paste, fromUpstream, 'ours');
  });
}

console.log('\nlive round trips:');
for (const format of FORMATS) {
  for (const password of ['', 'sekret 密码 🔑']) {
    const label = `${format}, ${password ? 'password' : 'no password'}`;
    await check(`upstream encrypts -> ours decrypts (${label})`, async () => {
      const key = CryptTool.getSymmetricKey();
      const [ct, adata] = toOurs(await CryptTool.cipher(
        key, password, JSON.stringify({ paste: TEXT }), toClient([null, format, 0, 0])));
      sameAs(oursDecrypt(ct, adata, Buffer.from(key, 'binary'), password).paste, TEXT, 'ours');
    });
    if (password && !NON_ASCII_OK) {
      skip(`ours encrypts -> upstream decrypts (${label})`, 'pre-2.0 clients hash non-ASCII passwords differently');
    } else {
      await check(`ours encrypts -> upstream decrypts (${label})`, async () => {
        const { key, ct, adata } = oursEncrypt(TEXT, { format, password });
        sameAs(pasteOf(await quiet(() => CryptTool.decipher(key.toString('binary'), password, toClient([ct, adata])))), TEXT, 'upstream');
      });
    }
  }
}

console.log('\nunencrypted options and negative cases:');
for (const [name, discussion, burnAfterReading] of [['discussion', 1, 0], ['burn after reading', 0, 1], ['both off', 0, 0]]) {
  await check(`adata layout matches upstream (${name})`, async () => {
    const key = CryptTool.getSymmetricKey();
    const [, theirs] = toOurs(await CryptTool.cipher(
      key, '', JSON.stringify({ paste: TEXT }), toClient([null, 'plaintext', discussion, burnAfterReading])));
    const ours = oursEncrypt(TEXT, { format: 'plaintext', discussion: !!discussion, burnAfterReading: !!burnAfterReading });
    // entry 0 holds the random IV and salt, everything after it must be identical
    if (JSON.stringify(theirs.slice(1)) !== JSON.stringify(ours.adata.slice(1))) {
      throw new Error(`${JSON.stringify(theirs.slice(1))} != ${JSON.stringify(ours.adata.slice(1))}`);
    }
  });
}
await check('tampered adata is refused by both', async () => {
  const { key, ct, adata } = oursEncrypt(TEXT, { format: 'plaintext' });
  const tampered = [adata[0], 'syntaxhighlighting', adata[2], adata[3]];
  let oursRefused = false;
  try { oursDecrypt(ct, tampered, key, ''); } catch { oursRefused = true; }
  if (!oursRefused) throw new Error('ours accepted tampered adata');
  const opened = await quiet(() => CryptTool.decipher(key.toString('binary'), '', toClient([ct, tampered])));
  if (opened && opened.length > 0) throw new Error('upstream accepted tampered adata');
});
await check('wrong password is refused by both', async () => {
  const { key, ct, adata } = oursEncrypt(TEXT, { format: 'plaintext', password: 'right' });
  let oursRefused = false;
  try { oursDecrypt(ct, adata, key, 'wrong'); } catch { oursRefused = true; }
  if (!oursRefused) throw new Error('ours accepted a wrong password');
  const opened = await quiet(() => CryptTool.decipher(key.toString('binary'), 'wrong', toClient([ct, adata])));
  if (opened && opened.length > 0) throw new Error('upstream accepted a wrong password');
});

console.log(`\n${clientVersion}: ${failed} failure(s), ${skipped} skipped`);
console.log(failed ? 'compatibility check FAILED' : 'all compatibility checks passed');
process.exit(failed ? 1 : 0);

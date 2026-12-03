#!/usr/bin/env node
/**
 * PrivateBin client, dependency-free Node.js >= 18. Implements the v2 document
 * format (since 1.3): deflate, then AES-256-GCM under a PBKDF2-HMAC-SHA256
 * (key | password) key; the key travels in the URL fragment. Interoperability is
 * verified by tests/upstream-compatibility.mjs. See references/privatebin-protocol.md.
 */
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import fs from 'node:fs';
import {pathToFileURL} from 'node:url';

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const FORMATS = {
  plaintext: 'plaintext', text: 'plaintext', clear: 'plaintext', cleartext: 'plaintext',
  markdown: 'markdown', md: 'markdown',
  syntaxhighlighting: 'syntaxhighlighting', code: 'syntaxhighlighting',
  snippet: 'syntaxhighlighting', syntax: 'syntaxhighlighting',
};

export function b58encode(buf) {
  let zeroes = 0;
  while (zeroes < buf.length && buf[zeroes] === 0) zeroes++;
  const digits = [];
  for (let i = zeroes; i < buf.length; i++) {
    let carry = buf[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) { digits.push(carry % 58); carry = (carry / 58) | 0; }
  }
  let out = '1'.repeat(zeroes);
  for (let i = digits.length - 1; i >= 0; i--) out += B58[digits[i]];
  return out;
}

export function b58decode(str) {
  let zeroes = 0;
  while (zeroes < str.length && str[zeroes] === '1') zeroes++;
  const bytes = [];
  for (let i = zeroes; i < str.length; i++) {
    let carry = B58.indexOf(str[i]);
    if (carry < 0) throw new Error(`invalid base58 character "${str[i]}"`);
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  const out = new Uint8Array(zeroes + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[zeroes + i] = bytes[bytes.length - 1 - i];
  return out;
}

/** PBKDF2(key | password, salt) -> AES key. Both inputs are raw bytes. */
function deriveKey(key, password, salt, iterations, bits) {
  return crypto.pbkdf2Sync(Buffer.concat([key, password]), salt, iterations, bits / 8, 'sha256');
}

/** Seal {paste: text} the way the PrivateBin browser client does. */
export function encrypt(text, { format = 'plaintext', password = '', discussion = false,
  burnAfterReading = false, key = crypto.randomBytes(32) } = {}) {
  const iv = crypto.randomBytes(16);
  const salt = crypto.randomBytes(8);
  const spec = [iv.toString('base64'), salt.toString('base64'), 100000, 256, 128, 'aes', 'gcm', 'zlib'];
  const adata = [spec, format, discussion ? 1 : 0, burnAfterReading ? 1 : 0];
  const plain = zlib.deflateRawSync(Buffer.from(JSON.stringify({ paste: text }), 'utf8'), { level: 7 });
  const c = crypto.createCipheriv('aes-256-gcm', deriveKey(key, Buffer.from(password, 'utf8'), salt, spec[2], spec[3]), iv);
  c.setAAD(Buffer.from(JSON.stringify(adata), 'utf8'));
  return { key, ct: Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]).toString('base64'), adata };
}

/** Open a document in the PrivateBin v2 format. Throws when the key or password is wrong. */
export function decrypt(ct, adata, key, password = '') {
  const spec = Array.isArray(adata[0]) ? adata[0] : adata;
  if (spec[5] !== 'aes' || spec[6] !== 'gcm') {
    throw new Error(`unsupported cipher "${spec[5]}-${spec[6]}" - only documents in the PrivateBin v2 format (1.3 or newer) are supported`);
  }
  const raw = Buffer.from(ct, 'base64');
  const tagLen = (spec[4] || 128) / 8;
  const aad = Buffer.from(JSON.stringify(adata), 'utf8');
  const tries = [Buffer.from(password, 'utf8')];
  if (password && /[^\x00-\x7f]/.test(password)) {
    // pre-2.0 clients truncated non-ASCII passwords: 1.7.x per UTF-16 code unit,
    // 2.x per code point, differing only outside the BMP, so try both.
    const perUnit = Buffer.alloc(password.length);
    for (let i = 0; i < password.length; i++) perUnit[i] = password.charCodeAt(i) & 0xff;
    const perPoint = Buffer.from([...password].map((c) => c.charCodeAt(0) & 0xff));
    for (const legacy of [perUnit, perPoint]) {
      if (!tries.some((t) => t.equals(legacy))) tries.push(legacy);
    }
  }
  let last;
  for (const pw of tries) {
    try {
      const d = crypto.createDecipheriv('aes-256-gcm',
        deriveKey(key, pw, Buffer.from(spec[1], 'base64'), spec[2] || 100000, spec[3] || 256),
        Buffer.from(spec[0], 'base64'));
      d.setAAD(aad);
      d.setAuthTag(raw.subarray(raw.length - tagLen));
      const plain = Buffer.concat([d.update(raw.subarray(0, raw.length - tagLen)), d.final()]);
      const json = (spec[7] === 'zlib' ? zlib.inflateRawSync(plain) : plain).toString('utf8');
      try { return JSON.parse(json); } catch { return { paste: json }; }
    } catch (e) { last = e; }
  }
  throw last;
}

/* ------------------------------------------------------------------ CLI --- */

function die(msg) { console.error(`error: ${msg}`); process.exit(1); }

const USAGE = `usage:
  privatebin.mjs upload --instance URL [--format plaintext|markdown|code]
                        [--file PATH | --text TEXT] [--expire VALUE]
                        [--password PW | --password-env VAR]
                        [--burn-after-reading] [--discussion] [--json]
  privatebin.mjs read   --link URL [--password PW | --password-env VAR]
                        [--out DIR] [--json]
  privatebin.mjs delete --link URL

  --instance   PrivateBin base URL, e.g. https://paste.example.org/
               Must come from the user - never pick or guess an instance.
  --format     plaintext (default), markdown or code (syntax highlighting)
  --expire     override the server default, e.g. 5min, 1hour, 1day, 1week
  --password   additionally protect the document (client side only).
               Prefer --password-env / PB_PASSWORD if the command line is
               logged or visible to other users.
  --burn-after-reading  document is deleted on the first read - you will not
               be able to read it again with this script
  --link       paste URL, including the "#<key>" fragment; for "delete" the
               delete URL that was reported after the upload
  --out DIR    also write attached files to DIR (use a private directory)
  --json       machine readable output
  --quiet      do not print the delete URL hint
  --insecure   allow plain HTTP (the key is then not protected in transit)
  --auth-env   name of a variable holding "user:pass" if the instance
               requires HTTP basic authentication for writes`;

function parseArgs(argv) {
  const cmd = argv[0];
  const opts = {};
  const flags = ['help', 'json', 'burnAfterReading', 'discussion', 'insecure', 'quiet'];
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) die(`unexpected argument "${arg}" (see: privatebin.mjs help)`);
    const key = arg.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    if (flags.includes(key)) { opts[key] = true; continue; }
    const value = argv[++i];
    if (value === undefined) die(`missing value for ${arg}`);
    opts[key] = value;
  }
  return { cmd, opts };
}

function getPassword(opts) {
  if (opts.password !== undefined) return opts.password;
  if (opts.passwordEnv) return process.env[opts.passwordEnv] ?? '';
  return process.env.PB_PASSWORD ?? '';
}

/** Validate a URL and turn it into {url, auth}; refuses plain HTTP by default. */
function checked(url, opts, what) {
  if (!['http:', 'https:'].includes(url.protocol)) die(`unsupported scheme in ${what}: ${url.protocol}`);
  let auth = null;
  if (url.username || url.password) {
    auth = 'Basic ' + Buffer.from(decodeURIComponent(url.username) + ':' + decodeURIComponent(url.password)).toString('base64');
    url.username = url.password = '';
  }
  if (url.protocol === 'http:' && !url.hostname.endsWith('.onion') && !opts.insecure) {
    die(`refusing to use plain HTTP for ${url.href} - the decryption key would travel unprotected. Confirm with the user, then pass --insecure`);
  }
  return { url, auth };
}

/** Add HTTP basic credentials from --auth-env, if requested. */
function withAuth(target, opts) {
  if (!opts.authEnv) return target;
  const cred = process.env[opts.authEnv] ?? '';
  if (!cred) die(`--auth-env: variable ${opts.authEnv} is empty`);
  target.auth = 'Basic ' + Buffer.from(cred).toString('base64');
  return target;
}

/** Read the expiration and format choices an instance offers from its web form. */
async function instanceOptions(target) {
  let html;
  try {
    // no X-Requested-With here: that header makes the instance answer with JSON, not the form
    html = await (await fetch(target.url.href, {
      headers: target.auth ? { Authorization: target.auth } : {},
    })).text();
  } catch { return { expirations: [], formatters: [] }; }
  const read = (id) => {
    const block = (html.match(new RegExp(`<select[^>]*id="${id}"[^>]*>([\\s\\S]{0,4000}?)<\\/select>`, 'i')) || [])[1] || '';
    return [...block.matchAll(/<option[^>]*value="([^"]+)"[^>]*>/gi)]
      .map((m) => ({ value: m[1], selected: /selected/i.test(m[0]) }));
  };
  return { expirations: read('pasteExpiration'), formatters: read('pasteFormatter') };
}

function headers(target) {
  const h = { 'X-Requested-With': 'JSONHttpRequest' };
  if (target.auth) h.Authorization = target.auth;
  return h;
}

/**
 * Turn the terse strings instances answer with into something actionable.
 * Returns null to keep the instance's own message.
 */
export function explain(reply, {id = null, posting = false, discussion = false} = {}) {
  const m = String(reply?.message ?? '').trim();
  if (/does not exist|has expired|been deleted/i.test(m)) {
    return id ? `document ${id} is unavailable - it expired, was deleted, or was already opened with burn-after-reading` : m;
  }
  if (/invalid document id/i.test(m)) {
    const len = id ? ` (this one has ${id.length} characters, ids are 16)` : '';
    return `${id ? `"${id}" is` : 'The document id in the link is'} not an id this instance accepts${len} - the link was probably truncated or mangled when it was copied`;
  }
  if (posting && /error saving document|error creating document/i.test(m)) {
    return `${m} - the instance could not write to its own storage; the document and this client are fine, so report it to the instance operator rather than retrying`;
  }
  if (posting && discussion && /invalid data/i.test(m)) {
    return 'the instance refused the document - instances with discussions disabled reject documents that ask for one, so retry without --discussion';
  }
  if (/invalid link or token/i.test(m)) {
    return 'the delete URL was refused - it is single use, so this document is already gone or the token was mistyped';
  }
  return null;
}

/** How long an instance asks us to wait before posting again, in seconds. */
export function waitRequested(message) {
  const m = /wait\s+(\d+(?:[.,]\d+)?)\s*second/i.exec(String(message ?? ''));
  return m ? parseFloat(m[1].replace(',', '.')) : null;
}

const MAX_WAIT = 30;   // beyond that the caller should decide, not us

async function send(target, body, explainWith = null) {
  const h = headers(target);
  let res;
  try {
    res = body === undefined
      ? await fetch(target.url.href, { headers: h })
      : await fetch(target.url.href, { method: 'POST', headers: { ...h, 'Content-Type': 'application/json' }, body });
  } catch (e) {
    die(`could not reach ${target.url.origin}: ${e.message}${target.auth ? '' : ' (does it need authentication? see --auth-env)'}`);
  }
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch {
    die(`HTTP ${res.status} from ${target.url.origin}, body was not JSON:\n${text.slice(0, 400)}`);
  }
  if (json.status !== 0) {
    // a rate-limit refusal means the document was not created, so waiting and
    // posting once more is safe; anything else is reported as it stands
    const wait = body !== undefined && !target.retried ? waitRequested(json.message) : null;
    if (wait !== null && wait <= MAX_WAIT) {
      console.error(`note: the instance wants ${wait}s between posts - waiting and retrying once`);
      await new Promise((done) => setTimeout(done, (wait + 0.5) * 1000));
      return send({ ...target, retried: true }, body, explainWith);
    }
    die(explainWith && explainWith(json)
      || `the instance reported an error${json.message ? `: ${json.message}` : ` (status ${json.status})`}`);
  }
  return json;
}

async function upload(opts) {
  if (!opts.instance) die('no --instance given: ask the user which PrivateBin instance to use, then pass it verbatim');
  const format = FORMATS[(opts.format || 'plaintext').toLowerCase()];
  if (!format) die(`unknown format "${opts.format}" - use plaintext, markdown or code`);

  let text;
  if (opts.text !== undefined) text = opts.text;
  else if (!opts.file || opts.file === '-') {
    if (process.stdin.isTTY) die('nothing to upload: pass --file PATH, --text TEXT or pipe the content on stdin');
    text = fs.readFileSync(0, 'utf8');
    opts.file = '(piped input)';
  } else {
    try { text = fs.readFileSync(opts.file, 'utf8'); }
    catch (e) { die(`cannot read ${opts.file}: ${e.message}`); }
  }
  if (!text.trim()) die(`nothing to upload${opts.file ? ` (${opts.file} is empty)` : ''}`);

  const base = new URL(opts.instance.trim().replace(/^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)$/, '$1/')
    .replace(/^(?![a-z][a-z0-9+.-]*:\/\/)/, 'https://'));
  base.search = ''; base.hash = '';
  if (!base.pathname.endsWith('/')) base.pathname += '/';
  const target = withAuth(checked(base, opts, '--instance'), opts);

  // instances silently fall back to their default for unknown expiry ids, so read what is offered
  const offered = await instanceOptions(target);
  const expireIds = offered.expirations.map((e) => e.value);
  if (opts.expire && expireIds.length && !expireIds.includes(opts.expire)) {
    die(`"${opts.expire}" is not offered by this instance - ask the user to choose one of: ${expireIds.join(', ')}`);
  }
  const expire = opts.expire || (offered.expirations.find((e) => e.selected) || {}).value || '';
  if (offered.formatters.length && !offered.formatters.some((f) => f.value === format)) {
    console.error(`note: this instance does not offer the "${format}" format, the document will be shown as plain text`);
  }

  const password = getPassword(opts);
  const { key, ct, adata } = encrypt(text, {
    format, password, discussion: !!opts.discussion, burnAfterReading: !!opts.burnAfterReading,
  });
  const body = { v: 2, adata, meta: { expire }, ct };

  const reply = await send(target, JSON.stringify(body), (j) => explain(j, {posting: true, discussion: !!opts.discussion}));
  if (!reply.id) die('the instance did not return a document id');
  // never send the key to another host than the one the user chose
  let canonical = new URL(`${base.href}?${reply.id}`);
  if (reply.url) {
    try {
      const reported = new URL(reply.url, base.href);
      if (reported.origin === base.origin) canonical = reported;
      else console.error(`note: ignoring cross-origin link "${reply.url}" reported by the instance`);
    } catch { /* keep our own URL */ }
  }
  const link = `${canonical.href}${opts.burnAfterReading ? '#-' : '#'}${b58encode(key)}`;
  const del = reply.deletetoken ? `${base.href}?pasteid=${reply.id}&deletetoken=${reply.deletetoken}` : null;
  if (opts.json) console.log(JSON.stringify({ link, id: reply.id, deleteUrl: del, format,
    expire: expire || 'instance default', passwordProtected: !!password,
    burnAfterReading: !!opts.burnAfterReading, discussion: !!opts.discussion }));
  else {
    console.log(link);
    if (del && !opts.quiet) console.error(`delete URL: ${del}`);
  }
}

async function read(opts) {
  if (!opts.link) die('no --link given: pass the full paste URL, including the "#<key>" fragment');
  const source = new URL(opts.link);
  const pasteId = (source.search.match(/^\?([A-Za-z0-9_-]+)/) || [])[1];
  if (!pasteId) die('no document id found in the link - pass the URL of the paste, e.g. https://instance/?abcdef#key');
  const keyB58 = source.hash.startsWith('#-') ? source.hash.slice(2) : source.hash.replace(/^#/, '');
  if (!keyB58) die('the link has no "#<key>" fragment, so the document cannot be decrypted - ask the user for the complete URL');
  let key = Buffer.from(b58decode(keyB58));
  if (key.length < 32) key = Buffer.concat([Buffer.alloc(32 - key.length), key]);

  source.hash = '';
  source.search = '?' + pasteId;
  const data = await send(withAuth(checked(source, opts, '--link'), opts), undefined, (j) => explain(j, {id: pasteId}));
  if (!data.ct || !data.adata) die('the response carries no PrivateBin v2 ciphertext - the document may predate PrivateBin 1.3 or the id may be wrong');

  const password = getPassword(opts);
  let doc;
  try {
    doc = decrypt(data.ct, data.adata, key, password);
  } catch (e) {
    die(password ? `decryption failed with the given password: ${e.message}`
      : `could not decrypt the document (${e.message}) - it may be password protected, ask the user for the password`);
  }
  const names = doc.attachment_name || [];
  if (opts.json) {
    console.log(JSON.stringify({ text: doc.paste ?? '',
      format: Array.isArray(data.adata[0]) ? data.adata[1] ?? null : null,
      meta: data.meta ?? {}, attachments: names }));
  } else {
    process.stdout.write(doc.paste ?? '');
    if (doc.paste && !doc.paste.endsWith('\n')) console.log();
    if (names.length) console.error(`attachments: ${names.join(', ')}`);
  }
  if (opts.out) {
    fs.mkdirSync(opts.out, { recursive: true });
    (doc.attachment || []).forEach((uri, i) => {
      const comma = String(uri).indexOf(',');
      const path = `${opts.out}/${names[i] || `attachment-${i + 1}`}`;
      fs.writeFileSync(path, Buffer.from(comma < 0 ? String(uri) : String(uri).slice(comma + 1), 'base64'));
      console.error(`saved ${path}`);
    });
  }
}

/** Revoke a document using the delete URL reported at upload time. */
async function remove(opts) {
  if (!opts.link) die('no --link given: pass the delete URL that was reported when the document was uploaded');
  const source = new URL(opts.link);
  const params = new URLSearchParams(source.search);
  const pasteId = params.get('pasteid');
  const token = params.get('deletetoken');
  if (!pasteId || !token) die('deleting needs the delete URL from the upload output - it carries the deletion token');
  source.hash = '';
  source.search = `?pasteid=${pasteId}&deletetoken=${token}`;
  await send(withAuth(checked(source, opts, '--link'), opts), undefined, (j) => explain(j, {}));
  console.log(`deleted ${pasteId}`);
}

// run the CLI only when executed directly, never when imported for the crypto
function invokedAsScript() {
  const entry = process.argv[1];
  if (!entry) return false;
  let resolved;
  try {
    resolved = pathToFileURL(fs.realpathSync(entry)).href;
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;   // a bug here must not silence the CLI
    return false;                            // argv[1] is not a file (node -e, REPL, embedding host)
  }
  return import.meta.url === resolved;
}

if (invokedAsScript()) {
  const { cmd, opts } = parseArgs(process.argv.slice(2));
  if (!cmd || cmd === 'help' || opts.help) { console.log(USAGE); process.exit(0); }
  if (cmd === 'upload') await upload(opts);
  else if (cmd === 'read') await read(opts);
  else if (cmd === 'delete') await remove(opts);
  else die(`unknown command "${cmd}" (see: privatebin.mjs help)`);
}

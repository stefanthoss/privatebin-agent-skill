#!/usr/bin/env node
/**
 * Offline self test: node scripts/selftest.mjs
 *
 * The vectors in ../assets/vectors.json come from the upstream test suite and
 * were produced by the official browser client, so decrypting them proves
 * compatibility with real pastes.
 */
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { decrypt, encrypt, explain, waitRequested } from './privatebin.mjs';

const here = new URL('.', import.meta.url).pathname;
const cli = (args, extra = []) =>
  spawnSync(process.execPath, [`${here}privatebin.mjs`, ...args, ...extra], {encoding: 'utf8'});

const { vectors } = JSON.parse(fs.readFileSync(new URL('../assets/vectors.json', import.meta.url), 'utf8'));

let failed = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'}  ${name}${detail ? ` (${detail})` : ''}`);
  if (!ok) failed++;
};

for (const [i, v] of vectors.entries()) {
  const label = `vector ${i + 1}, ${v.password ? 'password' : 'no password'}, ${Array.isArray(v.adata[0]) ? v.adata[0][7] : v.adata[7]} compression`;
  try {
    const doc = decrypt(v.ct, v.adata, Buffer.from(v.key, 'base64'), v.password);
    check(label, typeof doc.paste === 'string' && doc.paste.length > 20, `${doc.paste.length} chars`);
  } catch (e) {
    check(label, false, e.message);
  }
}

const text = '# Heading\nSome **markdown** with unicode: äöü 钥匙 🙂\n';
for (const password of ['', 'correct horse battery staple']) {
  const { key, ct, adata } = encrypt(text, { format: 'markdown', password });
  let ok = false, detail = '';
  try {
    ok = decrypt(ct, adata, key, password).paste === text;
    // a wrong password must never appear to succeed
    let wrongKeyWorks = true;
    try { decrypt(ct, adata, Buffer.alloc(32, 7), password); } catch { wrongKeyWorks = false; }
    detail = wrongKeyWorks ? 'wrong key accepted!' : `${ct.length} byte ciphertext`;
    ok = ok && !wrongKeyWorks;
  } catch (e) { detail = e.message; }
  check(`round trip, ${password ? 'with' : 'without'} password`, ok, detail);
}

/* Instances answer with terse strings; the agent needs to know what to do next. */
console.log('\ntranslating instance errors:');
{
  const gone = explain({status: 1, message: 'Document does not exist, has expired or has been deleted.'}, {id: 'ab'.repeat(8)});
  check('missing document explains the three causes', !!gone && /expired/.test(gone) && gone.includes('ab'.repeat(8)), gone);
  const bad = explain({status: 1, message: 'Invalid document ID.'}, {id: 'toolongid'});
  check('malformed id explains that the link was truncated', !!bad && /truncated/.test(bad), bad);
  const store = explain({status: 1, message: 'Error saving document. Sorry.'}, {posting: true});
  check('storage failure is blamed on the instance, not the document',
    !!store && /operator/.test(store) && !/retry/.test(store.replace(/rather than retrying/, '')), store);
  const token = explain({status: 1, message: 'Invalid link or token.'}, {});
  check('used delete token explained', !!token && /single use/.test(token), token);
  const disc = explain({status: 1, message: 'Invalid data.'}, {posting: true, discussion: true});
  check('discussion refused by the instance is explained', !!disc && /without --discussion/.test(disc), disc);
  check('unknown messages are passed through untouched',
    explain({status: 1, message: 'Please wait 10 seconds between each post.'}, {}) === null &&
    explain({status: 1, message: 'You have exceeded the traffic limits of this server.'}, {id: 'x'}) === null &&
    explain({status: 1, message: 'Invalid data.'}, {posting: true}) === null);
}

console.log('\nreading the instance rate limit:');
{
  check('waits the number of seconds the instance asked for',
    waitRequested('Please wait 10 seconds between each post.') === 10 &&
    waitRequested('You must wait 2.5 seconds') === 2.5);
  check('unrelated errors are not treated as a rate limit',
    waitRequested('Invalid data.') === null && waitRequested(undefined) === null);
}

/* The CLI must actually run when executed and stay silent when imported - a
   broken entry-point guard turns the whole tool into a no-op that exits 0. */
console.log('\ncommand line entry point:');
{
  const help = cli(['help']);
  check('help prints the usage', help.status === 0 && /^usage:/m.test(help.stdout), help.stderr.slice(0, 60));

  const noInstance = cli(['upload', '--text', 'x']);
  check('upload without an instance fails loudly',
    noInstance.status !== 0 && /--instance/.test(noInstance.stderr), noInstance.stdout + noInstance.stderr);

  const junkArgv = spawnSync(process.execPath,
    ['-e', `import('${here}privatebin.mjs').then(() => console.log('imported'))`, 'not-a-file'],
    {encoding: 'utf8'});
  check('importing never runs the CLI',
    junkArgv.status === 0 && junkArgv.stdout.trim() === 'imported', junkArgv.stderr.slice(0, 80));
}

console.log(failed ? `${failed} check(s) failed` : 'all checks passed');
process.exit(failed ? 1 : 0);

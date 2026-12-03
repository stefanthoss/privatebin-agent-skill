# PrivateBin v2 document format

What `scripts/privatebin.mjs` implements. Verified against the client code of
PrivateBin 1.7.9 and 2.1.1 (`js/privatebin.js`, `lib/FormatV2.php`,
`lib/Controller.php`), the ciphertexts in `assets/vectors.json` from the upstream
test suite, and `tests/upstream-compatibility.mjs` in CI.

## Envelope

`POST <instance>/` with `X-Requested-With: JSONHttpRequest` and
`Content-Type: application/json`:

```json
{
  "v": 2,
  "adata": [
    ["<b64 iv, 16 B>", "<b64 salt, 8 B>", 100000, 256, 128, "aes", "gcm", "zlib"],
    "plaintext | syntaxhighlighting | markdown",
    0,
    0
  ],
  "meta": { "expire": "1week" },
  "ct": "<b64 AES-256-GCM ciphertext + 16 B tag>"
}
```

Exactly these four top-level keys, `adata` exactly four entries (flags in order
discussion, burn-after-reading), `meta` exactly one key named `expire`:
`FormatV2::isValid()` rejects anything else with `"Invalid data."` - which is
also what instances with discussions disabled answer to a document that asks for
one. An `expire` value the instance does not offer is *not* rejected but
silently falls back to the instance default, which is why the script reads
`#pasteExpiration` from the instance's HTML first.

`GET <instance>/?<id>` with the same `X-Requested-With` header returns the
stored envelope plus `id`, `url` and `meta` at the top level; `status: 0` is
success, `status: 1` an error whose text is in `message`. Deletion is
`GET <instance>/?pasteid=<id>&deletetoken=<token>`.

## Payload

```
plaintext = JSON.stringify({ paste, attachment?, attachment_name? })   (UTF-8)
          | raw-deflate, no zlib header, level 7
          | AES-256-GCM, AAD = JSON.stringify(adata)
```

The AAD is the compact JSON of the whole `adata` array, including the base64 IV
and salt, so a tampering host cannot silently switch the formatter or the flags.

## Keys

- 32 random bytes per document.
- `PBKDF2-HMAC-SHA256(key_bytes || password_utf8, salt, 100000, 32)` - the
  password is only mixed in here and never transmitted, so a password-protected
  document is simply undecryptable without it.
- URL `<instance>/?<id>#<base58(key)>`, or `#-<base58(key)>` for
  burn-after-reading. Fragments never reach servers, so the key stays client
  side; leading zero bytes vanish in base58 and are padded back to 32 on read.
- Clients before 2.0 truncated non-ASCII passwords to the low byte of each
  character, and 1.7.x does so per UTF-16 code unit while 2.x does it per code
  point - they differ only for characters outside the BMP, so `decrypt()` tries
  UTF-8 plus both truncations.

## Not supported

ZeroBin and PrivateBin before 1.3 use the old `iv`/`salt`/`iter` JSON envelope
with SJCL; those are rejected with an explicit error instead of producing
garbage. The v2 format arrived in 1.3, WebCrypto replaced SJCL in 1.0 and
AES-GCM replaced CCM in 1.1.

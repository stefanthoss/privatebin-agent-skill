# privatebin-agent-skill

[Agent Skill](https://agentskills.io/specification) for sharing and reading
documents through a [PrivateBin](https://privatebin.info) instance. The agent
encrypts and decrypts locally in `scripts/privatebin.mjs` (Node.js >= 18, **no
dependencies**): upload a file, a snippet or markdown and get a link back, or
take such a link apart and print the document. Expiry and passwords are used
only when you ask for them. Works with any Agent Skills client; tested with
[Pi](https://docs.pi.dev/latest/skills).

Supports the PrivateBin v2 document format (1.3 and newer). ZeroBin and pre-1.3
documents are refused with a clear message instead of being mis-decrypted. CI
checks both directions against the official browser client of 1.7.9, 2.1.1 and
`master`.

## Install

Install under the skill's own name - validators require the directory name to
match the `name` in `SKILL.md`:

```bash
git clone <this-repo> ~/.agents/skills/privatebin   # user-wide
git clone <this-repo> .agents/skills/privatebin     # this project only
ln -s "$PWD" ~/.agents/skills/privatebin            # existing checkout
```

Pi looks in `~/.pi/agent/skills/`, `.agents/skills/` in the project or an
ancestor, `~/.agents/skills/`, or `"skills": ["path/to/this/dir"]` in
`~/.pi/agent/settings.json`; check with `/skill:privatebin`.

## Use

> Upload notes.md to https://paste.example.org/ and give me the link.

> Share this snippet as source code on https://paste.example.org/, keep it a
> day, password in `PW`.

> Read https://paste.example.org/?abc123#7YdC… - the password is in `PW`.

You always supply the instance: the skill never picks, guesses or searches for
one, and refuses plain HTTP unless told otherwise with `--insecure`.

## Script

```bash
node scripts/privatebin.mjs help
```

| Command | |
|---|---|
| `upload --instance URL [--format plaintext\|markdown\|code] [--file PATH\|--text TEXT\|stdin] [--expire VALUE] [--password-env VAR] [--burn-after-reading] [--discussion] [--json]` | encrypt and create; link on stdout, delete URL on stderr |
| `read --link URL [--password PW\|--password-env VAR] [--out DIR] [--json]` | fetch, decrypt, print; `--out` also writes attachments |
| `delete --link URL` | revoke a document with the delete URL from upload |

`--auth-env VAR` supplies `user:pass` for instances behind HTTP basic auth. The
instance's own expiry list is read before uploading, so an unsupported value
fails with the available choices instead of being silently downgraded, and a
refusal that asks for a pause between posts is waited out with one retry.

## Development

The skill runs on Node 18+; the harness needs Node 22.22.2+, 24.15+ or 26+ because
jsdom does.

```bash
node scripts/selftest.mjs         # offline check of crypto and CLI entry point
npm --prefix tests ci             # once, installs jsdom for the harness
node tests/upstream-compatibility.mjs  # vs the pinned ref; PB_UPSTREAM_REF=1.7.9 for 1.x
```

`tests/upstream-compatibility.mjs` downloads the real `js/privatebin.js` of a ref, runs
it in a headless DOM and proves both implementations open each other's documents
for every formatter, with and without password, and reject tampered `adata` and
wrong passwords identically. It is development-only; the skill itself has no
dependencies. [GitHub Actions](.github/workflows/test.yml) runs the self test on
Node 18, 22 and 24 plus the compatibility matrix on pull requests, weekly and
on demand.

`skills-ref validate` needs a checkout named `privatebin`:
`cp -r . /tmp/privatebin && skills-ref validate /tmp/privatebin`.

Protocol details: `references/privatebin-protocol.md`.

## License

[MIT](LICENSE)

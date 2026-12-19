# myosotis

*Myosotis* is the forget-me-not. Two command-line tools for keeping passwords neither lost nor all
behind one secret:

- **`myosotis-audit`** reads a model of your secrets (a JSON graph: stores, devices, memorized
  secrets, papers, servers, and what unlocks what) and checks it from metadata only, never reading a
  secret. It reports single points of failure, what is lost if you lose one device or one place,
  stores that unlock each other in a cycle, stale backups, overdue recovery drills, and vault exports
  left in clear.
- **`myosotis-kit`** keeps a recovery kit: each memorized secret encrypted with [age](https://age-encryption.org)
  to two or three independent hardware roots (YubiKeys through `age-plugin-yubikey`, a key derived
  from a Ledger seed through the Ledger OpenPGP app and `age-plugin-openpgp-card`, or a passphrase
  typed by a hardware password manager). It syncs the kit to a drive and to off-site servers.

The idea behind both: brains and muscle memory have few slots and forget what is practiced rarely,
so every memorized secret needs a second route rooted in hardware, and every route must be
exercised (a drill) before it is trusted.

## Install

```bash
uv tool install git+https://github.com/monperrus/myosotis
# or, in a project: uv pip install git+https://github.com/monperrus/myosotis
```

Python 3.12 or newer; no dependency. `myosotis-kit` needs `age` and, for its routes,
`age-plugin-yubikey` and `age-plugin-openpgp-card`; `sync` needs `rsync`.

## myosotis-audit

```bash
myosotis-audit                  # silent and exit 0 when every check passes on verified evidence
myosotis-audit --json           # the full report
myosotis-audit --model my.json  # another model
```

Exit 1 on any failure, 3 when nothing fails but some verdict rests on unverified evidence.
A minimal model:

```json
{
  "memory_slots": 4,
  "max_backup_age_days": 30,
  "nodes": {
    "master": {"kind": "memorized", "practice": "daily"},
    "laptop": {"kind": "device", "location": "home"},
    "token":  {"kind": "device", "location": "with-me"},
    "vault":  {"kind": "store",
               "access": [{"requires": ["laptop", "master"],
                           "evidence": {"source": "daily use", "status": "verified", "date": "2026-11-01"}}],
               "backups": [{"glob": "/media/me/backup/vault/*", "requires": ["token"]}]}
  },
  "drills": {"vault-restore": {"last": null, "every_days": 365, "how": "restore the vault from the drive"}}
}
```

`examples/stores.json` is a small model with deliberate weaknesses: `myosotis-audit --model
examples/stores.json` reports them (a store lost with one device or one site, no backup, a drill
never done).

Node kinds: `memorized`, `device`, `paper`, `store`, `derived`, `unknown`. An `access` path opens
the live node; a `backups` entry decrypts a copy of it. Edges carry optional evidence; only verified
edges give definite verdicts. `myosotis-audit --help` documents every check and field.

## myosotis-kit

```bash
myosotis-kit add unix-password                # type it twice; it is encrypted to every configured route
myosotis-kit verify unix-password --route yubikey   # decrypt, type it, prints match / MISMATCH (a drill)
myosotis-kit show unix-password --route card        # actual recovery
myosotis-kit list                             # which copies exist where
myosotis-kit sync                             # copy to the drive (if mounted) and every remote
```

Plaintexts are padded, so file sizes do not reveal secret lengths. Secrets never pass through argv,
the environment or disk in clear. `myosotis-kit --help` lists every command.

## myosotis-slots

A brain slot is one memorized value: the `memorized` nodes of the model. A node with the same value
as another says `"slot": "<that node>"` (one slot, several uses). Optional per slot: `uses` (where it
is typed), `kit` (its kit entry, default the node's name), `rehearsal` (a shell command printing the
time of its last natural use, e.g. the last boot for a boot-loader password), `practice`.

```bash
myosotis-slots test                 # one kit passphrase, then every slot: uses + cue shown, typed, compared
myosotis-slots test boot-password   # one slot
myosotis-slots status               # per slot: last test, last natural use; exit 1 when one is fading
myosotis-slots cues                 # `name: cue` per slot and alias, to fill a local cue file
myosotis-slots record < line.txt    # a result line from the browser page
```

Results (name, match or mismatch, date; never a value) go to `~/.local/state/myosotis/slots.json`.
Natural use counts as practice: a slot that is neither tested nor used within its window
(daily 3 days, weekly 10, monthly 35) is fading.

## The browser page

`myosotis-kit web DIR` writes a recovery page that needs nothing installed: `DIR/index.html` and the
kit files it reads in `DIR/kit/`. Serve DIR from a domain you own (setting `rp_id`) or open it from a
disk. In the page you unlock the kit, test every brain slot (its uses and cue shown, the answer compared,
never shown; the page then prints a line for `myosotis-slots record`) or show one entry.

- **Ledger:** the kit passphrase, typed by the hardware password manager, opens the scrypt
  `<name>.ledger.age` files. Works from a disk too.
- **YubiKey:** WebAuthn PRF. The page makes one browser key (X25519), wraps it under each enrolled
  YubiKey (`browser-key.passkey-<label>.age`, FIDO2 PIN and a touch) and shows its recipient; the kit
  then encrypts every entry to it natively (`<name>.browser.age`, `myosotis-kit add-browser-route`), so
  one touch opens them all. Needs the page served from `rp_id`: a passkey belongs to one domain, so
  each domain the page is served from has its own browser key, and every entry is encrypted to all of
  them (`add-browser-route --all` after adding one).

```bash
myosotis-kit web site/              # then serve site/ from rp_id, e.g. rsync it to your web server
# in the page: "Enrol a YubiKey", then put the downloaded file in the kit and the lines it shows in
# browser_keys (`label rp_id identity`) and, for a domain's first key, browser_recipients
myosotis-kit add-browser-route --all && myosotis-kit web site/
```

The age implementation is [typage](https://github.com/FiloSottile/typage), vendored as one file
(`myosotis/_web/age.bundle.js`, rebuilt by `webbuild/build.sh`, its hash checked by a test) and inlined
with the app; the page's Content-Security-Policy allows those two scripts by hash and no request but to
its own origin. The page holds slot and entry names and where each slot is typed; no cue and no secret.
Unlike the native routes, both browser routes put a key in the page's memory (the passphrase, or the
PRF-derived key and the browser key), never a device's own key.

## Configuration

`~/.config/myosotis/config.toml` (or `$MYOSOTIS_CONFIG`); environment variables override it,
relative paths are relative to the file:

```toml
[audit]
model = "stores.json"
cache = "~/.local/state/myosotis/newest.json"

[kit]
dir = "~/.local/share/myosotis/kit"
recipients = "~/.config/myosotis/age-recipients"     # age-plugin-yubikey recipients
identity = "~/.config/myosotis/age-identity"         # their identity stubs
card_recipients = "card-recipients.txt"              # OpenPGP card (e.g. Ledger) recipient
browser_recipients = "browser-recipients.txt"        # the browser key's recipient (from the page)
browser_keys = "browser-keys.txt"                    # `label rp_id identity` per YubiKey enrolled in the page
rp_id = "example.org"                                # the domain the browser page is served from
passphrase_entry = "kit"                             # the password manager entry that types the passphrase
drive_mount = "/media/me/backup"
drive_dir = "/media/me/backup/recovery-kit"
remotes = {offsite1 = "server1:recovery-kit/", offsite2 = "server2:recovery-kit/"}
model = "stores.json"                                # names the YubiKeys in prompts
cues = "~/.config/pin-cues.txt"                     # `name: cue` lines (myosotis-slots cues), 0600
pin_cue = "yubikey-pin"                              # the line shown before a YubiKey PIN prompt
repo = "~/notes/passwords"                           # a git repository bundled with the kit
```

Without configuration, nothing leaves the machine: no drive, no remote, no bundle.

## Development

```bash
uv venv && uv pip install -e . pytest pytest-cov mypy ruff playwright   # the page's test drives Google Chrome
.venv/bin/pytest && .venv/bin/mypy myosotis && .venv/bin/ruff check .
```

## License

MIT
